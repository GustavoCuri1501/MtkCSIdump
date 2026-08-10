// #define _GNU_SOURCE
#include "mt76_api.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <linux/nl80211.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <vector>

#ifdef __cplusplus
extern "C"
{
#endif
#include <netlink/attr.h>
#include <unl.h>
#ifdef __cplusplus
}
#endif

#include <net/if.h>
#include <unistd.h>

#define MTK_NL80211_VENDOR_ID 0x0ce7
#define CSI_DUMP_PER_NUM 100
#define CSI_MAX_COUNT CSI_BW320_DATA_COUNT

static inline u16 bw_to_subcarrier_count(u8 bw)
{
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

static struct unl unl;
static bool unl_ready = false;

enum mtk_nl80211_vendor_subcmds
{
    MTK_NL80211_VENDOR_SUBCMD_AMNT_CTRL = 0xae,
    MTK_NL80211_VENDOR_SUBCMD_CSI_CTRL = 0xc2,
    MTK_NL80211_VENDOR_SUBCMD_RFEATURE_CTRL = 0xc3,
    MTK_NL80211_VENDOR_SUBCMD_WIRELESS_CTRL = 0xc4,
    MTK_NL80211_VENDOR_SUBCMD_MU_CTRL = 0xc5,
    MTK_NL80211_VENDOR_SUBCMD_PHY_CAPA_CTRL = 0xc6,
};

enum mtk_vendor_attr_csi_ctrl
{
    MTK_VENDOR_ATTR_CSI_CTRL_UNSPEC,

    MTK_VENDOR_ATTR_CSI_CTRL_CFG,
    MTK_VENDOR_ATTR_CSI_CTRL_CFG_MODE,
    MTK_VENDOR_ATTR_CSI_CTRL_CFG_TYPE,
    MTK_VENDOR_ATTR_CSI_CTRL_CFG_VAL1,
    MTK_VENDOR_ATTR_CSI_CTRL_CFG_VAL2,
    MTK_VENDOR_ATTR_CSI_CTRL_MAC_ADDR,
    MTK_VENDOR_ATTR_CSI_CTRL_INTERVAL,

    MTK_VENDOR_ATTR_CSI_CTRL_DUMP_NUM,

    MTK_VENDOR_ATTR_CSI_CTRL_DATA,

    /* keep last */
    NUM_MTK_VENDOR_ATTRS_CSI_CTRL,
    MTK_VENDOR_ATTR_CSI_CTRL_MAX = NUM_MTK_VENDOR_ATTRS_CSI_CTRL - 1
};

enum mtk_vendor_attr_csi_data
{
    MTK_VENDOR_ATTR_CSI_DATA_UNSPEC,
    MTK_VENDOR_ATTR_CSI_DATA_PAD,

    MTK_VENDOR_ATTR_CSI_DATA_VER,
    MTK_VENDOR_ATTR_CSI_DATA_TS,
    MTK_VENDOR_ATTR_CSI_DATA_RSSI,
    MTK_VENDOR_ATTR_CSI_DATA_SNR,
    MTK_VENDOR_ATTR_CSI_DATA_BW,
    MTK_VENDOR_ATTR_CSI_DATA_CH_IDX,
    MTK_VENDOR_ATTR_CSI_DATA_TA,
    MTK_VENDOR_ATTR_CSI_DATA_I,
    MTK_VENDOR_ATTR_CSI_DATA_Q,
    MTK_VENDOR_ATTR_CSI_DATA_INFO,
    MTK_VENDOR_ATTR_CSI_DATA_RSVD1,
    MTK_VENDOR_ATTR_CSI_DATA_RSVD2,
    MTK_VENDOR_ATTR_CSI_DATA_RSVD3,
    MTK_VENDOR_ATTR_CSI_DATA_RSVD4,
    MTK_VENDOR_ATTR_CSI_DATA_TX_ANT,
    MTK_VENDOR_ATTR_CSI_DATA_RX_ANT,
    MTK_VENDOR_ATTR_CSI_DATA_MODE,
    MTK_VENDOR_ATTR_CSI_DATA_H_IDX,

    /* keep last */
    NUM_MTK_VENDOR_ATTRS_CSI_DATA,
    MTK_VENDOR_ATTR_CSI_DATA_MAX = NUM_MTK_VENDOR_ATTRS_CSI_DATA - 1
};

static struct nla_policy csi_ctrl_policy[NUM_MTK_VENDOR_ATTRS_CSI_CTRL];
static struct nla_policy csi_data_policy[NUM_MTK_VENDOR_ATTRS_CSI_DATA];

static std::vector<csi_data> csi_storage;
static std::vector<csi_data*> csi_list;

static void reset_unl()
{
    if (unl_ready) {
        unl_free(&unl);
        unl_ready = false;
    }
}

static bool ensure_unl_ready()
{
    if (unl_ready)
        return true;

    if (unl_genl_init(&unl, "nl80211") < 0) {
        fprintf(stderr, "Failed to connect to nl80211\n");
        return false;
    }

    unl_ready = true;
    return true;
}

class MT76APIPrivate
{
public:
    MT76APIPrivate()
    {
        csi_ctrl_policy[MTK_VENDOR_ATTR_CSI_CTRL_CFG].type = NLA_NESTED;
        csi_ctrl_policy[MTK_VENDOR_ATTR_CSI_CTRL_CFG_MODE].type = NLA_U8;
        csi_ctrl_policy[MTK_VENDOR_ATTR_CSI_CTRL_CFG_TYPE].type = NLA_U8;
        csi_ctrl_policy[MTK_VENDOR_ATTR_CSI_CTRL_CFG_VAL1].type = NLA_U8;
        csi_ctrl_policy[MTK_VENDOR_ATTR_CSI_CTRL_CFG_VAL2].type = NLA_U8;
        csi_ctrl_policy[MTK_VENDOR_ATTR_CSI_CTRL_MAC_ADDR].type = NLA_NESTED;
        csi_ctrl_policy[MTK_VENDOR_ATTR_CSI_CTRL_DUMP_NUM].type = NLA_U16;
        csi_ctrl_policy[MTK_VENDOR_ATTR_CSI_CTRL_DATA].type = NLA_NESTED;

        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_VER].type = NLA_U8;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_TS].type = NLA_U32;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_RSSI].type = NLA_U8;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_SNR].type = NLA_U8;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_BW].type = NLA_U8;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_CH_IDX].type = NLA_U8;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_TA].type = NLA_NESTED;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_I].type = NLA_NESTED;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_Q].type = NLA_NESTED;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_INFO].type = NLA_U32;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_RSVD1].type = NLA_U8;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_RSVD2].type = NLA_U16;

        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_TX_ANT].type = NLA_U16;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_RX_ANT].type = NLA_U16;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_MODE].type = NLA_U8;
        csi_data_policy[MTK_VENDOR_ATTR_CSI_DATA_H_IDX].type = NLA_U32;
    }

    ~MT76APIPrivate()
    {
        csi_list.clear();
        csi_storage.clear();
        csi_storage.shrink_to_fit();
        reset_unl();
    }

    static int md_csi_dump_cb(struct nl_msg* msg, void* arg)
    {
        (void)arg;
        nlattr* tb[NUM_MTK_VENDOR_ATTRS_CSI_CTRL];
        nlattr* tb_data[NUM_MTK_VENDOR_ATTRS_CSI_DATA];
        nlattr* attr;
        nlattr* cur;
        size_t idx;
        int rem;

        attr = unl_find_attr(&unl, msg, NL80211_ATTR_VENDOR_DATA);
        if (!attr) {
            fprintf(stderr, "Testdata attribute not found\n");
            return NL_SKIP;
        }

        nla_parse_nested(tb, MTK_VENDOR_ATTR_CSI_CTRL_MAX, attr, csi_ctrl_policy);

        if (!tb[MTK_VENDOR_ATTR_CSI_CTRL_DATA])
            return NL_SKIP;

        nla_parse_nested(tb_data, MTK_VENDOR_ATTR_CSI_DATA_MAX, tb[MTK_VENDOR_ATTR_CSI_CTRL_DATA], csi_data_policy);

        if (!(tb_data[MTK_VENDOR_ATTR_CSI_DATA_VER] && tb_data[MTK_VENDOR_ATTR_CSI_DATA_TS] &&
              tb_data[MTK_VENDOR_ATTR_CSI_DATA_RSSI] && tb_data[MTK_VENDOR_ATTR_CSI_DATA_SNR] &&
              tb_data[MTK_VENDOR_ATTR_CSI_DATA_BW] && tb_data[MTK_VENDOR_ATTR_CSI_DATA_CH_IDX] &&
              tb_data[MTK_VENDOR_ATTR_CSI_DATA_TA] && tb_data[MTK_VENDOR_ATTR_CSI_DATA_I] &&
              tb_data[MTK_VENDOR_ATTR_CSI_DATA_Q] && tb_data[MTK_VENDOR_ATTR_CSI_DATA_INFO] &&
              tb_data[MTK_VENDOR_ATTR_CSI_DATA_MODE] && tb_data[MTK_VENDOR_ATTR_CSI_DATA_H_IDX])) {
            fprintf(stderr, "Attributes error for CSI data\n");
            return NL_SKIP;
        }

        csi_storage.emplace_back();
        csi_data* c = &csi_storage.back();
        memset(c, 0, sizeof(*c));

        c->rssi = nla_get_u8(tb_data[MTK_VENDOR_ATTR_CSI_DATA_RSSI]);
        c->snr = nla_get_u8(tb_data[MTK_VENDOR_ATTR_CSI_DATA_SNR]);
        c->data_bw = nla_get_u8(tb_data[MTK_VENDOR_ATTR_CSI_DATA_BW]);
        c->ch_bw = tb_data[MTK_VENDOR_ATTR_CSI_DATA_RSVD1] ? nla_get_u8(tb_data[MTK_VENDOR_ATTR_CSI_DATA_RSVD1])
                                                           : c->data_bw;
        c->data_num = tb_data[MTK_VENDOR_ATTR_CSI_DATA_RSVD2] ? nla_get_u16(tb_data[MTK_VENDOR_ATTR_CSI_DATA_RSVD2])
                                                              : 0;
        c->pri_ch_idx = nla_get_u8(tb_data[MTK_VENDOR_ATTR_CSI_DATA_CH_IDX]);
        c->rx_mode = nla_get_u8(tb_data[MTK_VENDOR_ATTR_CSI_DATA_MODE]);

        c->tx_idx = tb_data[MTK_VENDOR_ATTR_CSI_DATA_TX_ANT] ? nla_get_u16(tb_data[MTK_VENDOR_ATTR_CSI_DATA_TX_ANT])
                                                             : 0;
        c->rx_idx = tb_data[MTK_VENDOR_ATTR_CSI_DATA_RX_ANT] ? nla_get_u16(tb_data[MTK_VENDOR_ATTR_CSI_DATA_RX_ANT])
                                                             : 0;

        c->ext_info = nla_get_u32(tb_data[MTK_VENDOR_ATTR_CSI_DATA_INFO]);
        c->h_idx = nla_get_u32(tb_data[MTK_VENDOR_ATTR_CSI_DATA_H_IDX]);
        c->ts = nla_get_u32(tb_data[MTK_VENDOR_ATTR_CSI_DATA_TS]);

        idx = 0;
        nla_for_each_nested(cur, tb_data[MTK_VENDOR_ATTR_CSI_DATA_TA], rem)
        {
            if (idx < ETH_ALEN)
                c->ta[idx++] = nla_get_u8(cur);
        }

        size_t i_samples = 0;
        idx = 0;
        nla_for_each_nested(cur, tb_data[MTK_VENDOR_ATTR_CSI_DATA_I], rem)
        {
            if (idx < CSI_MAX_COUNT) {
                c->data_i[idx++] = nla_get_u16(cur);
                i_samples++;
            }
        }

        size_t q_samples = 0;
        idx = 0;
        nla_for_each_nested(cur, tb_data[MTK_VENDOR_ATTR_CSI_DATA_Q], rem)
        {
            if (idx < CSI_MAX_COUNT) {
                c->data_q[idx++] = nla_get_u16(cur);
                q_samples++;
            }
        }

        if (!c->data_num || c->data_num > CSI_MAX_COUNT) {
            u16 parsed_count = static_cast<u16>(std::min(i_samples, q_samples));
            c->data_num = parsed_count ? parsed_count : bw_to_subcarrier_count(c->ch_bw);
        }

        if (!c->ch_bw && c->data_num) {
            if (c->data_num >= CSI_BW320_DATA_COUNT)
                c->ch_bw = 4;
            else if (c->data_num >= CSI_BW160_DATA_COUNT)
                c->ch_bw = 3;
            else if (c->data_num >= CSI_BW80_DATA_COUNT)
                c->ch_bw = 2;
            else if (c->data_num >= CSI_BW40_DATA_COUNT)
                c->ch_bw = 1;
            else
                c->ch_bw = 0;
        }

        return NL_SKIP;
    }

    std::vector<csi_data*>* motion_detection_dump(const char* wifi, int pkt_num)
    {
        struct nl_msg* msg;
        nlattr* data;

        int if_idx = if_nametoindex(wifi);
        if (!if_idx) {
            fprintf(stderr, "%s\n", strerror(errno));
            return NULL;
        }

        csi_list.clear();
        csi_storage.clear();
        if (pkt_num > 0)
            csi_storage.reserve(static_cast<size_t>(pkt_num) * 2);

        // DIAG FINA: logar size/capacity a cada dump (stderr, leve)
        fprintf(stderr, "[diag] dump start: storage_size=%zu storage_cap=%zu list_size=%zu list_cap=%zu\n",
                csi_storage.size(), csi_storage.capacity(), csi_list.size(), csi_list.capacity());

        int rounds = (pkt_num + CSI_DUMP_PER_NUM - 1) / CSI_DUMP_PER_NUM;
        if (rounds <= 0)
            rounds = 1;

        // Fix leak: recriar socket nl a cada iteração (como 276b4b08).
        // O socket persistente (ensure_unl_ready) acumula buffers internos do
        // libnl-tiny entre chamadas, causando OOM em ~3-4 min de captura contínua.
        // Trade-off: unl_genl_init ~1ms por chamada, mas elimina o leak.
        for (int i = 0; i < rounds; i++) {
            if (unl_genl_init(&unl, "nl80211") < 0) {
                fprintf(stderr, "Failed to connect to nl80211\n");
                continue;
            }

            msg = unl_genl_msg(&unl, NL80211_CMD_VENDOR, true);
            if (!msg) {
                fprintf(stderr, "nl80211 msg alloc failed\n");
                unl_free(&unl);
                continue;
            }

            if (nla_put_u32(msg, NL80211_ATTR_IFINDEX, if_idx) ||
                nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, MTK_NL80211_VENDOR_ID) ||
                nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD, MTK_NL80211_VENDOR_SUBCMD_CSI_CTRL)) {
                nlmsg_free(msg);
                unl_free(&unl);
                continue;
            }

            data = nla_nest_start(msg, NL80211_ATTR_VENDOR_DATA | NLA_F_NESTED);
            if (!data) {
                nlmsg_free(msg);
                unl_free(&unl);
                continue;
            }

            if (nla_put_u16(msg, MTK_VENDOR_ATTR_CSI_CTRL_DUMP_NUM, CSI_DUMP_PER_NUM)) {
                nlmsg_free(msg);
                unl_free(&unl);
                continue;
            }

            nla_nest_end(msg, data);

            int ret = unl_genl_request(&unl, msg, md_csi_dump_cb, NULL);
            if (ret) {
                fprintf(stderr, "nl80211 call failed: %s\n", strerror(-ret));
            }

            unl_free(&unl);
        }

        csi_list.reserve(csi_storage.size());
        for (auto& item : csi_storage)
            csi_list.push_back(&item);

        return &csi_list;
    }

    int md_csi_set_attr(int band, struct nl_msg* msg, u8 mode, u8 type, u8 v1, u32 v2)
    {
        (void)band;

        nlattr* data = nla_nest_start(msg, MTK_VENDOR_ATTR_CSI_CTRL_CFG | NLA_F_NESTED);
        if (!data)
            return -ENOMEM;

        nla_put_u8(msg, MTK_VENDOR_ATTR_CSI_CTRL_CFG_MODE, mode);
        nla_put_u8(msg, MTK_VENDOR_ATTR_CSI_CTRL_CFG_TYPE, type);
        nla_put_u8(msg, MTK_VENDOR_ATTR_CSI_CTRL_CFG_VAL1, v1);
        nla_put_u32(msg, MTK_VENDOR_ATTR_CSI_CTRL_CFG_VAL2, v2);

        nla_nest_end(msg, data);

        return 0;
    }

    int md_csi_set(int band, int idx, u8 mode, u8 type, u8 v1, u32 v2)
    {
        struct nl_msg* msg;
        nlattr* data;

        fprintf(stderr, "enter md_csi_set()\n");

        if (!ensure_unl_ready())
            return 2;

        msg = unl_genl_msg(&unl, NL80211_CMD_VENDOR, false);
        if (!msg)
            return -ENOMEM;

        if (nla_put_u32(msg, NL80211_ATTR_IFINDEX, idx) ||
            nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, MTK_NL80211_VENDOR_ID) ||
            nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD, MTK_NL80211_VENDOR_SUBCMD_CSI_CTRL)) {
            nlmsg_free(msg);
            return -EMSGSIZE;
        }

        data = nla_nest_start(msg, NL80211_ATTR_VENDOR_DATA | NLA_F_NESTED);
        if (!data) {
            nlmsg_free(msg);
            return -ENOMEM;
        }

        md_csi_set_attr(band, msg, mode, type, v1, v2);
        nla_nest_end(msg, data);

        int ret = unl_genl_request(&unl, msg, NULL, NULL);
        if (ret) {
            fprintf(stderr, "nl80211 call failed: %s\n", strerror(-ret));
            reset_unl();
        }

        return ret;
    }

    int motion_detection_start(const char* wifi)
    {
        int if_idx = if_nametoindex(wifi);
        if (!if_idx) {
            fprintf(stderr, "%s\n", strerror(errno));
            return 2;
        }

        int band = strtoul(wifi + (strlen(wifi) - 1), NULL, 0);

        int ret = md_csi_set(band, if_idx, 2, 3, 0, 34);
        if (ret == -EINVAL || ret == -EOPNOTSUPP) {
            fprintf(stderr, "md start: md_csi_set (QoS data) not supported, trying fallback\n");
            ret = 0;
        } else if (ret) {
            fprintf(stderr, "md start: md_csi_set (QoS data) failed: %s\n", strerror(-ret));
            return ret;
        }

        ret = md_csi_set(band, if_idx, 2, 9, 1, 0);
        if (ret == -EINVAL || ret == -EOPNOTSUPP) {
            fprintf(stderr, "md start: md_csi_set (data output by event) not supported, trying fallback\n");
            ret = 0;
        } else if (ret) {
            fprintf(stderr, "md start: md_csi_set (data output by event) failed: %s\n", strerror(-ret));
            return ret;
        }

        ret = md_csi_set(band, if_idx, 1, 0, 0, 0);
        if (ret) {
            fprintf(stderr, "md start: md_csi_set (csi start) failed: %s\n", strerror(-ret));
            return ret;
        }

        return ret;
    }

    int motion_detection_stop(const char* wifi)
    {
        int if_idx = if_nametoindex(wifi);
        if (!if_idx) {
            fprintf(stderr, "%s\n", strerror(errno));
            return 2;
        }

        int band = strtoul(wifi + (strlen(wifi) - 1), NULL, 0);

        int ret = md_csi_set(band, if_idx, 0, 0, 0, 0);
        if (ret) {
            fprintf(stderr, "md stop: md_csi_set (csi stop) failed: %s\n", strerror(-ret));
            return ret;
        }

        return ret;
    }
};

MT76API::MT76API()
{
    d = new MT76APIPrivate();
}

MT76API::~MT76API()
{
    delete d;
}

std::vector<csi_data*>* MT76API::motion_detection_dump(const char* wifi, int pkt_num)
{
    return d->motion_detection_dump(wifi, pkt_num);
}

int MT76API::motion_detection_start(const char* wifi)
{
    return d->motion_detection_start(wifi);
}

int MT76API::motion_detection_stop(const char* wifi)
{
    return d->motion_detection_stop(wifi);
}

// Diagnóstico de memória — pra investigar leak (csi_storage/csi_list são static globais)
size_t MT76API::get_csi_storage_size() const { return csi_storage.size(); }
size_t MT76API::get_csi_storage_capacity() const { return csi_storage.capacity(); }
size_t MT76API::get_csi_list_size() const { return csi_list.size(); }
size_t MT76API::get_csi_list_capacity() const { return csi_list.capacity(); }
