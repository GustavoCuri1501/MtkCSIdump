#include "parser_mt76.h"

#include "wifi_drv_api/mt76_api.h"

#include <algorithm>
#include <complex>
#include <vector>

static int resolve_num_subcarriers(const csi_data *csi)
{
    if (!csi)
        return CSI_BW20_DATA_COUNT;

    if (csi->data_num >= CSI_BW20_DATA_COUNT && csi->data_num <= CSI_BW320_DATA_COUNT)
        return static_cast<int>(csi->data_num);

    const u8 bw = (csi->ch_bw <= 4) ? csi->ch_bw : csi->data_bw;
    switch (bw) {
        case 0: return CSI_BW20_DATA_COUNT;
        case 1: return CSI_BW40_DATA_COUNT;
        case 2: return CSI_BW80_DATA_COUNT;
        case 3: return CSI_BW160_DATA_COUNT;
        case 4: return CSI_BW320_DATA_COUNT;
        default: return CSI_BW20_DATA_COUNT;
    }
}

std::vector<std::vector<double>> ParserMT76::processRawData(void *data, int antIdx)
{
    std::vector<std::vector<std::complex<double>>> csi_per_antenna(
        ANTENNA_NUM,
        std::vector<std::complex<double>>(CSI_BW320_DATA_COUNT));

    std::vector<csi_data *> *list = (std::vector<csi_data *> *)data;
    std::vector<std::vector<double>> tones_per_packet[ANTENNA_NUM];

    for (int it = 0; it < static_cast<int>(list->size()); it++)
    {
        csi_data *csi = list->at(it);
        if (!csi)
            continue;

        int num_subcarriers = resolve_num_subcarriers(csi);
        num_subcarriers = std::min(num_subcarriers, static_cast<int>(CSI_BW320_DATA_COUNT));

        for (int i = 0; i < num_subcarriers; i++)
        {
            std::complex<double> csi_complex(csi->data_i[i], csi->data_q[i]);
            csi_per_antenna[csi->rx_idx][i] = csi_complex;
        }

        if (csi->rx_idx == antIdx)
        {
            int start_idx = (num_subcarriers >= 64) ? 2 : 1;
            int end_idx = num_subcarriers - 1;

            std::vector<double> iq_data;
            iq_data.reserve(static_cast<size_t>(std::max(0, end_idx - start_idx)) * 2);

            for (int i = start_idx; i < end_idx; i++) {
                iq_data.push_back(static_cast<double>(csi->data_i[i]));
                iq_data.push_back(static_cast<double>(csi->data_q[i]));
            }

            tones_per_packet[antIdx].push_back(iq_data);
        }
    }

    return tones_per_packet[antIdx];
}
