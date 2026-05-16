#include "motion_detector.h"

#include "wifi_drv_api/mt76_api.h"

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <unistd.h>

MotionDetector* MotionDetector::instance = nullptr;

MotionDetector& MotionDetector::getInstance()
{
    if (instance == nullptr)
        instance = new MotionDetector();

    return *instance;
}

static int resolve_num_subcarriers(const csi_data* csi)
{
    if (!csi)
        return CSI_BW20_DATA_COUNT;

    if (csi->data_num >= CSI_BW20_DATA_COUNT && csi->data_num <= CSI_BW320_DATA_COUNT)
        return static_cast<int>(csi->data_num);

    const u8 bw = (csi->ch_bw <= 4) ? csi->ch_bw : csi->data_bw;
    switch (bw) {
    case 0:
        return CSI_BW20_DATA_COUNT;
    case 1:
        return CSI_BW40_DATA_COUNT;
    case 2:
        return CSI_BW80_DATA_COUNT;
    case 3:
        return CSI_BW160_DATA_COUNT;
    case 4:
        return CSI_BW320_DATA_COUNT;
    default:
        return CSI_BW20_DATA_COUNT;
    }
}

static unsigned parse_uint_env(const char* name, unsigned fallback, unsigned minv, unsigned maxv)
{
    const char* raw = getenv(name);
    if (!raw || !*raw)
        return fallback;

    char* end = nullptr;
    unsigned long v = strtoul(raw, &end, 10);
    if (!end || *end != '\0')
        return fallback;

    if (v < minv)
        v = minv;
    if (v > maxv)
        v = maxv;

    return static_cast<unsigned>(v);
}

static const char* mode_to_string(CsiRunMode mode)
{
    switch (mode) {
    case CsiRunMode::Full:
        return "full";
    case CsiRunMode::ParseOnly:
        return "parse_only";
    case CsiRunMode::DumpOnly:
        return "dump_only";
    default:
        return "full";
    }
}

void MotionDetector::loadRuntimeConfig()
{
    dumpPktNum = parse_uint_env("CSI_DUMP_PKT_NUM", 100, 3, 1000);
    diagLogIntervalSec = parse_uint_env("CSI_DIAG_LOG_INTERVAL", 5, 0, 3600);

    const char* mode = getenv("CSI_MODE");
    runMode = CsiRunMode::Full;
    if (mode) {
        std::string v(mode);
        std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (v == "parse_only")
            runMode = CsiRunMode::ParseOnly;
        else if (v == "dump_only")
            runMode = CsiRunMode::DumpOnly;
    }

    nextDiagLog = std::chrono::steady_clock::now();

    std::cout << "CSI runtime config: mode=" << mode_to_string(runMode) << " dump_pkt_num=" << dumpPktNum
              << " diag_log_interval=" << diagLogIntervalSec << "s interval_ms=" << interval << std::endl;
}

void MotionDetector::maybeLogDiagnostics(size_t dumped_packets, size_t parsed_packets, size_t sent_packets)
{
    if (diagLogIntervalSec == 0)
        return;

    const auto now = std::chrono::steady_clock::now();
    if (now < nextDiagLog)
        return;

    nextDiagLog = now + std::chrono::seconds(diagLogIntervalSec);

    size_t vm_rss_kb = 0;
    size_t vm_size_kb = 0;
    size_t vm_data_kb = 0;

    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line)) {
        unsigned long val = 0;
        if (sscanf(line.c_str(), "VmRSS: %lu", &val) == 1) {
            vm_rss_kb = static_cast<size_t>(val);
            continue;
        }
        if (sscanf(line.c_str(), "VmSize: %lu", &val) == 1) {
            vm_size_kb = static_cast<size_t>(val);
            continue;
        }
        if (sscanf(line.c_str(), "VmData: %lu", &val) == 1) {
            vm_data_kb = static_cast<size_t>(val);
            continue;
        }
    }

    std::cout << "CSI diag: mode=" << mode_to_string(runMode) << " dumped=" << dumped_packets
              << " parsed=" << parsed_packets << " sent=" << sent_packets << " vmrss_kb=" << vm_rss_kb
              << " vmsize_kb=" << vm_size_kb << " vmdata_kb=" << vm_data_kb
              << " txbuf_cap=" << txBuffer.capacity() << std::endl;
}

bool MotionDetector::buildCsiMessage(const csi_data* meta, int antennaIdx, int startIdx, int endIdx,
                                     std::vector<uint8_t>& outBuffer)
{
    if (!meta || endIdx <= startIdx)
        return false;

    const uint32_t totalSamples = static_cast<uint32_t>(endIdx - startIdx);
    const size_t messageSize = sizeof(CsiPacketHeader) + static_cast<size_t>(totalSamples) * sizeof(CsiSample);
    outBuffer.resize(messageSize);

    CsiPacketHeader header;
    memset(&header, 0, sizeof(header));
    header.timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
    header.antenna_idx = static_cast<uint32_t>(antennaIdx);
    header.packet_count = 1;
    header.total_samples = totalSamples;
    memcpy(header.ta, meta->ta, ETH_ALEN);
    header.rssi = meta->rssi;
    header.snr = meta->snr;
    header.noise = static_cast<int16_t>(meta->rssi - static_cast<int16_t>(meta->snr));
    header.pkt_sn = meta->pkt_sn;
    header.ch_bw = meta->ch_bw;
    header.rx_mode = meta->rx_mode;

    uint8_t* ptr = outBuffer.data();
    memcpy(ptr, &header, sizeof(CsiPacketHeader));
    ptr += sizeof(CsiPacketHeader);

    for (int i = startIdx; i < endIdx; i++) {
        CsiSample sample;
        sample.i = static_cast<double>(meta->data_i[i]);
        sample.q = static_cast<double>(meta->data_q[i]);
        memcpy(ptr, &sample, sizeof(CsiSample));
        ptr += sizeof(CsiSample);
    }

    return true;
}

void MotionDetector::sendUdpBuffer(const std::vector<uint8_t>& buffer)
{
    if (!udpServerRunning || udpSocket < 0 || buffer.empty())
        return;

    udpMutex.lock();
    auto clients = udpClients;
    udpMutex.unlock();

    if (clients.empty())
        return;

    for (const auto& client : clients) {
        struct sockaddr_in clientAddr;
        memset(&clientAddr, 0, sizeof(clientAddr));
        clientAddr.sin_family = AF_INET;
        clientAddr.sin_port = htons(client.second);

        if (inet_pton(AF_INET, client.first.c_str(), &clientAddr.sin_addr) <= 0)
            continue;

        ssize_t sent = sendto(udpSocket, buffer.data(), buffer.size(), 0, (struct sockaddr*)&clientAddr,
                              sizeof(clientAddr));

        if (sent < 0) {
            std::cerr << "Failed to send UDP data to " << client.first << ":" << client.second << ": "
                      << strerror(errno) << std::endl;
        }
    }
}

void MotionDetector::runMonitoring()
{
    size_t dumpedPackets = 0;
    size_t parsedPackets = 0;
    size_t sentPackets = 0;
    size_t pilotCheckCounter = 0;
    bool pilotCheckDone = false;

    while (!stopFlag.load()) {
        std::vector<csi_data*>* list = wifi.motion_detection_dump(ifname.c_str(), static_cast<int>(dumpPktNum));

        if (list) {
            dumpedPackets += list->size();

            if (runMode != CsiRunMode::DumpOnly) {
                for (const auto* csi : *list) {
                    if (!csi)
                        continue;

                    const int antenna = static_cast<int>(csi->rx_idx);
                    if (antenna < 0 || antenna >= ANTENNA_NUM)
                        continue;

                    int num_subcarriers = resolve_num_subcarriers(csi);
                    num_subcarriers = std::min(num_subcarriers, static_cast<int>(CSI_BW320_DATA_COUNT));

                    const int start_idx = (num_subcarriers >= 64) ? 2 : 1;
                    const int end_idx = num_subcarriers - 1;
                    if (end_idx <= start_idx)
                        continue;

                    if (!buildCsiMessage(csi, antenna, start_idx, end_idx, txBuffer))
                        continue;

                    parsedPackets++;

                    if (runMode == CsiRunMode::Full) {
                        sendUdpBuffer(txBuffer);
                        sentPackets++;
                    }
                }
            }
        }

        // PILOT CHECK: write to file every batch (first time only)
        if (!pilotCheckDone && dumpedPackets >= 100) {
            pilotCheckDone = true;
            // Check latest CSI data for pilot tones
            std::vector<csi_data*>* checkList = wifi.motion_detection_dump(ifname.c_str(), 3);
            if (checkList && !checkList->empty()) {
                FILE* f = fopen("/tmp/pilot_check.log", "w");
                if (f) {
                    for (const auto* csi : *checkList) {
                        if (!csi) continue;
                        int num_sc = resolve_num_subcarriers(csi);
                        num_sc = std::min(num_sc, static_cast<int>(CSI_BW320_DATA_COUNT));
                        int pilot_indices[][8] = {
                            {6,23,41,58,68,85,107,124},   // pri_ch=0
                            {9,26,38,55,132,149,171,188},  // pri_ch=1
                            {4,21,43,60,70,87,105,122},   // pri_ch=2
                            {6,23,100,117,139,156,233,250}, // pri_ch=3
                        };
                        for (int s = 0; s < 4; s++) {
                            double max_pilot = 0;
                            int nonzero = 0;
                            for (int p = 0; p < 8; p++) {
                                if (pilot_indices[s][p] < num_sc) {
                                    double val = std::abs(static_cast<double>(csi->data_i[pilot_indices[s][p]]));
                                    if (val > max_pilot) max_pilot = val;
                                    if (val > 1) nonzero++;
                                }
                            }
                            fprintf(f, "PRI_CH=%d DATA_NUM=%d MAX_PILOT_I=%.2f NONZERO=%d/8\n",
                                    s, csi->data_num, max_pilot, nonzero);
                        }
                    }
                    fclose(f);
                }
            }
        }

        maybeLogDiagnostics(dumpedPackets, parsedPackets, sentPackets);
        std::this_thread::sleep_for(std::chrono::milliseconds(interval));
    }
}

void MotionDetector::udpServerListen()
{
    char buffer[1024];
    struct sockaddr_in clientAddr;
    socklen_t clientAddrLen = sizeof(clientAddr);

    while (udpServerRunning) {
        ssize_t recvLen = recvfrom(udpSocket, buffer, sizeof(buffer) - 1, 0, (struct sockaddr*)&clientAddr,
                                   &clientAddrLen);
        if (recvLen > 0) {
            buffer[recvLen] = '\0';
            if (strcmp(buffer, "register") == 0) {
                char clientIp[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &clientAddr.sin_addr, clientIp, INET_ADDRSTRLEN);
                int clientPort = ntohs(clientAddr.sin_port);
                addUdpClient(clientIp, clientPort);
            }
        }
    }
}

int MotionDetector::startMonitoring(std::string ifname, unsigned interval)
{
    int ret;

    if (isMonitoring)
        stopMonitoring();

    if (interval == 0)
        return -1;

    this->ifname = ifname;
    this->interval = interval;
    loadRuntimeConfig();

    ret = wifi.motion_detection_start(this->ifname.c_str());
    startMon = std::chrono::steady_clock::now();
    if (!ret) {
        isMonitoring = true;
        stopFlag.store(false);
        monitorWorker = std::thread(&MotionDetector::runMonitoring, this);
    }

    return ret;
}

int MotionDetector::stopMonitoring()
{
    int ret;

    stopFlag.store(true);
    if (monitorWorker.joinable())
        monitorWorker.join();

    ret = wifi.motion_detection_stop(ifname.c_str());
    if (!ret) {
        isMonitoring = false;
        ifname.clear();
        interval = 0;
        txBuffer.clear();
    }

    return ret;
}

int MotionDetector::setAntennaIdx(unsigned idx)
{
    if (idx >= ANTENNA_NUM)
        return -1;

    dataMutex.lock();
    antMonIdx = idx;
    dataMutex.unlock();

    return 0;
}

unsigned MotionDetector::getAntennaIdx()
{
    dataMutex.lock();
    unsigned antIdx = antMonIdx;
    dataMutex.unlock();

    return antIdx;
}

double MotionDetector::getMotion()
{
    dataMutex.lock();
    double motion = motion_result;
    dataMutex.unlock();

    return motion;
}

bool MotionDetector::getIsMonitoring()
{
    return isMonitoring;
}

int MotionDetector::startUdpServer(int port)
{
    if (udpServerRunning) {
        std::cerr << "UDP server is already running" << std::endl;
        return -1;
    }

    udpSocket = socket(AF_INET, SOCK_DGRAM, 0);
    if (udpSocket < 0) {
        std::cerr << "Failed to create UDP socket: " << strerror(errno) << std::endl;
        return -1;
    }

    int opt = 1;
    if (setsockopt(udpSocket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        std::cerr << "Failed to set socket options: " << strerror(errno) << std::endl;
        close(udpSocket);
        return -1;
    }

    struct sockaddr_in serverAddr;
    memset(&serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_addr.s_addr = INADDR_ANY;
    serverAddr.sin_port = htons(port);

    if (bind(udpSocket, (struct sockaddr*)&serverAddr, sizeof(serverAddr)) < 0) {
        std::cerr << "Failed to bind UDP socket: " << strerror(errno) << std::endl;
        close(udpSocket);
        return -1;
    }

    udpServerRunning = true;
    udpServerWorker = std::thread(&MotionDetector::udpServerListen, this);
    std::cout << "UDP server started successfully on port " << port << std::endl;
    return 0;
}

int MotionDetector::stopUdpServer()
{
    if (!udpServerRunning) {
        return 0;
    }

    udpServerRunning = false;

    shutdown(udpSocket, SHUT_RDWR);

    if (udpServerWorker.joinable()) {
        udpServerWorker.join();
    }

    if (udpSocket >= 0) {
        close(udpSocket);
        udpSocket = -1;
    }

    udpMutex.lock();
    udpClients.clear();
    udpMutex.unlock();

    std::cout << "UDP server stopped" << std::endl;
    return 0;
}

void MotionDetector::addUdpClient(const std::string& clientIp, int clientPort)
{
    udpMutex.lock();
    auto it = std::find(udpClients.begin(), udpClients.end(), std::make_pair(clientIp, clientPort));
    if (it == udpClients.end()) {
        udpClients.push_back(std::make_pair(clientIp, clientPort));
        std::cout << "Added UDP client: " << clientIp << ":" << clientPort << std::endl;
    }
    udpMutex.unlock();
}

void MotionDetector::removeUdpClient(const std::string& clientIp, int clientPort)
{
    udpMutex.lock();
    auto it = std::find(udpClients.begin(), udpClients.end(), std::make_pair(clientIp, clientPort));
    if (it != udpClients.end()) {
        udpClients.erase(it);
        std::cout << "Removed UDP client: " << clientIp << ":" << clientPort << std::endl;
    }
    udpMutex.unlock();
}
