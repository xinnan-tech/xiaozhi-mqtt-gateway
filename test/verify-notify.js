// 完整验证：连接网关 -> 收 CONNACK -> 调 HTTP API 下发 notify -> 解码设备收到的 PUBLISH
const net = require('net');
const crypto = require('crypto');

const MAC_PARTS = ['a0', '85', 'e3', 'f4', '49', '34'];
const CLIENT_ID = `GID_test@@@${MAC_PARTS.join('_')}@@@36c98363-3656-43cb-a00f-8bced2391a90`;
const USERNAME = Buffer.from(JSON.stringify({ ip: '127.0.0.1' })).toString('base64');
const SIGNATURE_KEY = 'DemoSignatureKey2026';
const PASSWORD = crypto.createHmac('sha256', SIGNATURE_KEY).update(`${CLIENT_ID}|${USERNAME}`).digest('base64');
const API_TOKEN = crypto.createHash('sha256').update(new Date().toISOString().slice(0, 10) + SIGNATURE_KEY).digest('hex');

function str(s) { const b = Buffer.from(s); const p = Buffer.alloc(2); p.writeUInt16BE(b.length); return Buffer.concat([p, b]); }
function pkt(t, f, p) { const h = Buffer.from([(t << 4) | (f || 0)]); const len = []; let l = p.length; do { let d = l % 128; l = Math.floor(l / 128); if (l > 0) d |= 0x80; len.push(d); } while (l > 0); return Buffer.concat([h, Buffer.from(len), p]); }

const s = net.connect(18830, '127.0.0.1');
let notifyReceived = false;

s.on('connect', () => {
    const v = Buffer.concat([str('MQTT'), Buffer.from([4, 0xC2]), Buffer.from([0x01, 0xF4]), str(CLIENT_ID), str(USERNAME), str(PASSWORD)]);
    s.write(pkt(1, 0, v));
    // 等 CONNACK + 注册完成后再调 HTTP API
    setTimeout(() => {
        fetch('http://127.0.0.1:18007/api/commands/' + encodeURIComponent(CLIENT_ID).replaceAll('%40', '@'), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${API_TOKEN}` },
            body: JSON.stringify({ type: 'notify', audio_url: 'http://192.168.1.10:8000/reminder.ogg', subtitles: [{ start_ms: 0, text: '该吃药了' }, { start_ms: 1800, text: '吃完饭再吃' }] })
        }).then(r => r.json()).then(j => console.log('API 响应:', JSON.stringify(j)));
    }, 500);
});

let buf = Buffer.alloc(0);
s.on('data', d => {
    buf = Buffer.concat([buf, d]);
    while (buf.length >= 2) {
        // varint 解析：b 最终等于 头部总字节数（1 字节类型 + N 字节剩余长度）
        let m = 1, v = 0, b = 1, g;
        do { if (b >= buf.length) return; g = buf[b++]; v += (g & 127) * m; m *= 128; } while ((g & 0x80) !== 0);
        if (buf.length < b + v) return;
        const t = buf[0] >> 4;
        const body = buf.subarray(b, b + v);
        if (t === 3) {
            const tl = body.readUInt16BE(0);
            const topic = body.toString('utf8', 2, 2 + tl);
            const payload = body.toString('utf8', 2 + tl);
            console.log(`收到 PUBLISH topic=${topic}`);
            console.log(`payload: ${payload}`);
            try {
                const j = JSON.parse(payload);
                if (j.type === 'notify' && j.audio_url === 'http://192.168.1.10:8000/reminder.ogg' && Array.isArray(j.subtitles) && j.subtitles.length === 2 && j.subtitles[0].text === '该吃药了' && j.subtitles[1].start_ms === 1800) {
                    notifyReceived = true;
                    console.log('PASS: notify 消息逐字段校验通过');
                }
            } catch (e) { console.log('payload 非 JSON:', e.message); }
        }
        buf = buf.subarray(b + v);
    }
});

setTimeout(() => {
    console.log(notifyReceived ? 'PASS' : 'FAIL');
    process.exit(notifyReceived ? 0 : 1);
}, 4000);
