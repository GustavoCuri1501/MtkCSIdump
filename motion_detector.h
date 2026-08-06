#pragma once

#include <atomic>
#include <chrono>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "wifi_drv_api/mt76_api.h"

// Header version — increment when struct layout changes. Receiver checks this.
// v1 = original 20B (legacy). v2 = 36B ext (rssi/snr, no tx_idx). v3 = 41B (this).
constexpr uint8_t CSI_HEADER_VERSION = 3;

struct CsiPacketHeader {  // 41 bytes
    uint8_t  version;       // [0]    header version (CSI_HEADER_VERSION)
    uint64_t timestamp;     // [1:9]  wall-clock em NANOSSEGUNDOS
    uint32_t antenna_idx;   // [9:13] rx_idx (antena Rx)
    uint32_t packet_count;  // [13:17] sempre 1
    uint32_t total_samples; // [17:21] nº de subcarriers
    uint8_t  ta[ETH_ALEN];  // [21:27] MAC do TX
    int8_t   rssi;          // [27]    RSSI por-antenna (dBm)
    uint8_t  snr;           // [28]    SNR por-antenna
    uint8_t  ch_bw;         // [29]    channel bandwidth
    uint8_t  rx_mode;       // [30]    rx mode (HT/VHT/HE)
    uint16_t tx_idx;        // [31:33] antena TX (do driver)
    uint32_t h_idx;         // [33:37] sequence de hardware (MCU)
    uint32_t seq;           // [37:41] contador local do CSIdump
} __attribute__((packed));

struct CsiSample {
    double i;  // In-phase component
    double q;  // Quadrature component
} __attribute__((packed));

constexpr int ANTENNA_NUM = 3;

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
    uint32_t seqCounter = 0;  // contador local incremental (pra header.seq)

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
