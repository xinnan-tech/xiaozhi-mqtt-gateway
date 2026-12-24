// 诊断：连接网关，打印所有下行原始字节，验证凭证握手
const net = require('net');
const crypto = require('crypto');

const MAC_PARTS = ['a0', '85', 'e3', 'f4', '49', '34'];
const CLIENT_ID = `GID_test@@@${MAC_PARTS.join('_')}@@@36c98363-3656-43cb-a00f-8bced2391a90`;
const USERNAME = Buffer.from(JSON.stringify({ ip: '127.0.0.1' })).toString('base64');
const SIGNATURE_KEY = process.env.MQTT_SIGNATURE_KEY || 'DemoSignatureKey2026';
const PASSWORD = crypto.createHmac('sha256', SIGNATURE_KEY).update(`${CLIENT_ID}|${USERNAME}`).digest('base64');

function str(s) { const b = Buffer.from(s); const p = Buffer.alloc(2); p.writeUInt16BE(b.length); return Buffer.concat([p, b]); }
function mqttPacket(type, flags, payload) {
    const header = Buffer.from([(type << 4) | (flags || 0)]);
    const len = [];
    let l = payload.length;
    do { let d = l % 128; l = Math.floor(l / 128); if (l > 0) d |= 0x80; len.push(d); } while (l > 0);
    return Buffer.concat([header, Buffer.from(len), payload]);
}

const socket = net.connect(parseInt(process.env.MQTT_PORT) || 18830, '127.0.0.1');
socket.on('connect', () => {
    console.log('USERNAME =', USERNAME);
    console.log('PASSWORD =', PASSWORD);
    const variable = Buffer.concat([str('MQTT'), Buffer.from([4, 0xC2]), Buffer.from([0x01, 0xF4]), str(CLIENT_ID), str(USERNAME), str(PASSWORD)]);
    socket.write(mqttPacket(1, 0, variable));
});
socket.on('data', (d) => {
    console.log('<< raw:', d.toString('hex'));
    console.log('<< as utf8 (best effort):', JSON.stringify(d.toString('utf8')));
});
socket.on('error', (e) => console.error('error:', e.message));
socket.on('close', () => { console.log('connection closed'); process.exit(0); });
setTimeout(() => process.exit(0), 6000);
