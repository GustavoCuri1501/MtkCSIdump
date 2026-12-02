#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "wifi_drv_api/mt76_api.h"

struct CsiPacketHeader {
    uint64_t timestamp;
    uint32_t antenna_idx;
    uint32_t packet_count;
    uint32_t total_samples;
    uint8_t ta[ETH_ALEN];
    int8_t rssi;
    uint8_t snr;
    int16_t noise;
    uint16_t pkt_sn;
    uint8_t ch_bw;
    uint8_t rx_mode;
    uint16_t tx_idx;  // probe: reuses the reserved[2] slot
    uint32_t h_idx;   // MCU sequence number (ordering ground truth)
    uint32_t ts;      // MCU clock in us
} __attribute__((packed));

static_assert(sizeof(CsiPacketHeader) == 44, "wire v2 header is 44B");
static_assert(offsetof(CsiPacketHeader, tx_idx) == 34, "tx_idx offset");
static_assert(offsetof(CsiPacketHeader, h_idx) == 36, "h_idx offset");
static_assert(offsetof(CsiPacketHeader, ts) == 40, "ts offset");

struct CsiSample {
    double i;  // In-phase component
    double q;  // Quadrature component
} __attribute__((packed));

constexpr int ANTENNA_NUM = 4;

enum class CsiRunMode {
    Full,
    ParseOnly,
    DumpOnly,
};

class MotionDetector
{
public:
    static MotionDetector& getInstance();

    MotionDetector(const MotionDetector&) = delete;
    MotionDetector& operator=(const MotionDetector&) = delete;

    int startMonitoring(std::string ifname, unsigned interval);
    int stopMonitoring();

    int setAntennaIdx(unsigned idx);
    unsigned getAntennaIdx();
    double getMotion();
    bool getIsMonitoring();
    int startUdpServer(int port);
    int stopUdpServer();
    void addUdpClient(const std::string& clientIp, int clientPort);
    void removeUdpClient(const std::string& clientIp, int clientPort);

private:
    void runMonitoring();
    void udpServerListen();
    void loadRuntimeConfig();
    void maybeLogDiagnostics(size_t dumped_packets, size_t parsed_packets, size_t sent_packets);
    bool buildCsiMessage(const csi_data* meta, int antennaIdx, int startIdx, int endIdx,
                         std::vector<uint8_t>& outBuffer);
    void sendUdpBuffer(const std::vector<uint8_t>& buffer);

    static MotionDetector* instance;
    MotionDetector()
        : isMonitoring(false),
          stopFlag(false),
          interval(0),
          dumpPktNum(100),
          diagLogIntervalSec(5),
          runMode(CsiRunMode::Full),
          antMonIdx(0),
          motion_result(0.0),
          udpServerRunning(false),
          udpSocket(-1) {}

    std::string ifname;
    std::atomic<bool> stopFlag;
    std::chrono::time_point<std::chrono::steady_clock> startMon;
    std::chrono::time_point<std::chrono::steady_clock> nextDiagLog;

    unsigned interval;
    unsigned dumpPktNum;
    unsigned diagLogIntervalSec;
    CsiRunMode runMode;

    std::vector<uint8_t> txBuffer;

    unsigned antMonIdx;
    MT76API wifi;

    double motion_result;
    bool isMonitoring;
    std::thread monitorWorker;
    std::thread udpServerWorker;
    std::mutex dataMutex;
    std::mutex udpMutex;
    std::vector<std::pair<std::string, int>> udpClients;
    int udpSocket;
    bool udpServerRunning;
};
