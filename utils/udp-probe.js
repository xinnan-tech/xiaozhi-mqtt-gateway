/**
 * udp_probe 协议编解码与 SSRC（connectionId）分配
 *
 * 32 字节定长探测包：
 *   | type 1B | flags 1B | payload_len 2B | ssrc 4B | reserved 4B | probe_seq 4B | auth_tag 16B |
 * auth_tag = HMAC-SHA256(key, header[0:16])[0:16]
 */
const crypto = require('crypto');

const UDP_TYPE_AUDIO = 0x01;
const UDP_TYPE_PROBE_PING = 0x02;
const UDP_TYPE_PROBE_PONG = 0x03;

const PROBE_HEADER_SIZE = 16;
const PROBE_TAG_SIZE = 16;
const PROBE_PACKET_SIZE = PROBE_HEADER_SIZE + PROBE_TAG_SIZE;   // 32
const PROBE_PAYLOAD_LEN = 16;                                   // payload_len 固定值

/**
 * 解析探测包头（不做认证）
 * @param {Buffer} packet 至少 16 字节
 * @returns {{type:number, flags:number, payloadLen:number, ssrc:number, reserved:number, probeSeq:number}|null}
 */
function parseProbeHeader(packet) {
    if (!Buffer.isBuffer(packet) || packet.length < PROBE_HEADER_SIZE) return null;
    return {
        type: packet.readUInt8(0),
        flags: packet.readUInt8(1),
        payloadLen: packet.readUInt16BE(2),
        ssrc: packet.readUInt32BE(4),
        reserved: packet.readUInt32BE(8),
        probeSeq: packet.readUInt32BE(12)
    };
}

/**
 * 校验固定字段
 * @returns {string|null} 不合法返回原因，合法返回 null
 */
function checkProbeFixedFields(packet) {
    if (!Buffer.isBuffer(packet)) return '不是 Buffer';
    if (packet.length !== PROBE_PACKET_SIZE) return `长度应为 ${PROBE_PACKET_SIZE}，实际 ${packet.length}`;
    const h = parseProbeHeader(packet);
    if (h.flags !== 0) return 'flags 必须为 0';
    if (h.payloadLen !== PROBE_PAYLOAD_LEN) return `payload_len 应为 ${PROBE_PAYLOAD_LEN}`;
    if (h.reserved !== 0) return 'reserved 必须为 0';
    if (h.probeSeq < 1) return 'probe_seq 必须从 1 开始';
    return null;
}

/** 计算 16 字节截断认证值 */
function computeProbeTag(key, header) {
    return crypto.createHmac('sha256', key).update(header).digest().subarray(0, PROBE_TAG_SIZE);
}

/** 定时安全比较认证值 */
function verifyProbeTag(key, header, tag) {
    if (!Buffer.isBuffer(tag) || tag.length !== PROBE_TAG_SIZE) return false;
    const expected = computeProbeTag(key, header);
    return crypto.timingSafeEqual(tag, expected);
}

/**
 * 构造探测包（PING / PONG）
 * @param {Buffer|number} ssrc 4 字节 SSRC，或 32 位无符号整数
 */
function buildProbePacket(type, key, ssrc, probeSeq) {
    if (type !== UDP_TYPE_PROBE_PING && type !== UDP_TYPE_PROBE_PONG) {
        throw new Error('无效的探测包类型');
    }
    if (!Buffer.isBuffer(key) || key.length !== PROBE_PAYLOAD_LEN) {
        throw new Error('密钥必须是 16 字节原始字节');
    }
    if (!Number.isInteger(probeSeq) || probeSeq < 1 || probeSeq > 0xFFFFFFFF) {
        throw new Error('probe_seq 必须是 1..0xFFFFFFFF 的整数');
    }
    const header = Buffer.alloc(PROBE_HEADER_SIZE);
    header.writeUInt8(type, 0);
    header.writeUInt8(0, 1);
    header.writeUInt16BE(PROBE_PAYLOAD_LEN, 2);
    if (Buffer.isBuffer(ssrc)) {
        if (ssrc.length !== 4) throw new Error('SSRC 必须是 4 字节');
        ssrc.copy(header, 4);
    } else {
        if (!Number.isInteger(ssrc) || ssrc < 0 || ssrc > 0xFFFFFFFF) {
            throw new Error('SSRC 必须是 32 位无符号整数');
        }
        header.writeUInt32BE(ssrc, 4);
    }
    header.writeUInt32BE(0, 8);            // reserved
    header.writeUInt32BE(probeSeq, 12);
    return Buffer.concat([header, computeProbeTag(key, header)]);
}

/**
 * 校验 PING 并生成 PONG：除 type 改为 0x03 外，头部与 PING 完全一致
 * @returns {{pong: Buffer, header: object}|null} 校验失败返回 null
 */
function buildPong(key, pingPacket) {
    if (checkProbeFixedFields(pingPacket) !== null) return null;
    const header = parseProbeHeader(pingPacket);
    if (header.type !== UDP_TYPE_PROBE_PING) return null;
    if (!verifyProbeTag(key, pingPacket.subarray(0, PROBE_HEADER_SIZE),
        pingPacket.subarray(PROBE_HEADER_SIZE, PROBE_PACKET_SIZE))) {
        return null;
    }
    // 头部仅改 type，认证值必须重算
    const pongHeader = Buffer.from(pingPacket.subarray(0, PROBE_HEADER_SIZE));
    pongHeader.writeUInt8(UDP_TYPE_PROBE_PONG, 0);
    const pong = Buffer.concat([pongHeader, computeProbeTag(key, pongHeader)]);
    return { pong, header: parseProbeHeader(pong) };
}

/** connectionId 分配器：兼作探测包 SSRC，分配即占用，连接关闭时释放 */
class ConnectionIdAllocator {
    /** @param {() => number} rng 返回 [0,1)，测试可注入确定性实现 */
    constructor(rng = Math.random) {
        this.rng = rng;
        this.reserved = new Set();
        this.maxId = 0xFFFFFFFF;        // 分配范围 0..maxId-1，0xFFFFFFFF 保留
        this.maxRandomAttempts = 1000;
    }

    allocate() {
        if (this.reserved.size >= this.maxId) {
            throw new Error('连接 ID 已耗尽');
        }
        for (let i = 0; i < this.maxRandomAttempts; i++) {
            const id = Math.floor(this.rng() * this.maxId);
            if (!this.reserved.has(id)) {
                this.reserved.add(id);
                return id;
            }
        }
        // 随机多次未命中时线性探测兜底
        let id = Math.floor(this.rng() * this.maxId);
        for (let i = 0; i < this.maxId; i++) {
            if (!this.reserved.has(id)) {
                this.reserved.add(id);
                return id;
            }
            id = (id + 1) % this.maxId;
        }
        throw new Error('连接 ID 分配失败');
    }

    release(id) {
        this.reserved.delete(id);
    }

    get size() {
        return this.reserved.size;
    }
}

module.exports = {
    UDP_TYPE_AUDIO,
    UDP_TYPE_PROBE_PING,
    UDP_TYPE_PROBE_PONG,
    PROBE_HEADER_SIZE,
    PROBE_TAG_SIZE,
    PROBE_PACKET_SIZE,
    PROBE_PAYLOAD_LEN,
    parseProbeHeader,
    checkProbeFixedFields,
    computeProbeTag,
    verifyProbeTag,
    buildProbePacket,
    buildPong,
    ConnectionIdAllocator
};
