// 模拟设备：连接 MQTT 网关，握手 hello（不启动音频），订阅 devices/p2p/<mac>，
// 打印收到的所有下行消息。用于验证 notify 下发链路。
const net = require('net');
const crypto = require('crypto');

const MAC_PARTS = ['a0', '85', 'e3', 'f4', '49', '34'];
const MAC = MAC_PARTS.join(':');
const CLIENT_ID = `GID_test@@@${MAC_PARTS.join('_')}@@@36c98363-3656-43cb-a00f-8bced2391a90`;
const REPLY_TOPIC = `devices/p2p/${MAC_PARTS.join('_')}`;
const USERNAME = Buffer.from(JSON.stringify({ ip: '127.0.0.1' })).toString('base64');
const SIGNATURE_KEY = process.env.MQTT_SIGNATURE_KEY || '';
const PASSWORD = crypto.createHmac('sha256', SIGNATURE_KEY).update(`${CLIENT_ID}|${USERNAME}`).digest('base64');

function mqttPacket(type, flags, payload) {
    const header = Buffer.from([(type << 4) | (flags || 0)]);
    const len = [];
    let l = payload.length;
    do {
        let digit = l % 128;
        l = Math.floor(l / 128);
        if (l > 0) digit |= 0x80;
        len.push(digit);
    } while (l > 0);
    return Buffer.concat([header, Buffer.from(len), payload]);
}

function str(s) { const b = Buffer.from(s); const p = Buffer.alloc(2); p.writeUInt16BE(b.length); return Buffer.concat([p, b]); }

const socket = net.connect(parseInt(process.env.MQTT_PORT) || 1883, '127.0.0.1');

socket.on('connect', () => {
    // CONNECT
    const variable = Buffer.concat([str('MQTT'), Buffer.from([4, 0xC2]), Buffer.from([0x01, 0xF4]), str(CLIENT_ID), str(USERNAME), str(PASSWORD)]);
    socket.write(mqttPacket(1, 0, variable));
    // SUBSCRIBE devices/p2p/<mac>
    const subPayload = Buffer.concat([Buffer.from([0x00, 0x01]), str(REPLY_TOPIC), Buffer.from([0])]);
    socket.write(mqttPacket(8, 2, subPayload));
    // 注意：不发 hello（本地无 WebSocket 聊天服务器，hello 会失败导致断开）。
    // notify 只需要 MQTT 控制连接在线即可接收。
    // MCP initialize（网关下发）等待回复超时无妨，不影响连接保持。
    console.log(`模拟设备已上线，等待下行消息，订阅主题: ${REPLY_TOPIC}`);
});

let buffer = Buffer.alloc(0);
socket.on('data', (data) => {
    buffer = Buffer.concat([buffer, data]);
    while (buffer.length >= 2) {
        // parse remaining length
        let multiplier = 1, value = 0, bytesRead = 1, digit;
        do {
            if (bytesRead >= buffer.length) return;
            digit = buffer[bytesRead++];
            value += (digit & 127) * multiplier;
            multiplier *= 128;
        } while ((digit & 0x80) !== 0);
        if (buffer.length < 1 + bytesRead + value) return;
        const type = buffer[0] >> 4;
        const body = buffer.subarray(1 + bytesRead, 1 + bytesRead + value);
        if (type === 3) { // PUBLISH
            const topicLen = body.readUInt16BE(0);
            const topic = body.toString('utf8', 2, 2 + topicLen);
            const payload = body.toString('utf8', 2 + topicLen);
            console.log(`<< topic=${topic} payload=${payload}`);
        } else if (type === 13) {
            // PINGRESP, ignore
        } else {
            console.log(`<< packet type=${type} len=${value}`);
        }
        buffer = buffer.subarray(1 + bytesRead + value);
    }
});

socket.on('error', (e) => console.error('socket error:', e.message));
setInterval(() => socket.write(mqttPacket(12, 0, Buffer.alloc(0))), 15000); // PINGREQ
console.log(`模拟设备已启动 clientId=${CLIENT_ID}`);
