// notify 接口集成测试：通过 HTTP API 下发 notify，验证各分支
const crypto = require('crypto');

const GATEWAY = 'http://127.0.0.1:18007';
const KEY = process.env.MQTT_SIGNATURE_KEY || 'DemoSignatureKey2026';
const CLIENT_ID = 'GID_test@@@a0_85_e3_f4_49_34@@@36c98363-3656-43cb-a00f-8bced2391a90';
const TOKEN = crypto.createHash('sha256').update(new Date().toISOString().slice(0, 10) + KEY).digest('hex');

async function call(body, clientId = CLIENT_ID) {
    const res = await fetch(`${GATEWAY}/api/commands/${encodeURIComponent(clientId).replaceAll('%40', '@')}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${TOKEN}` },
        body: JSON.stringify(body)
    });
    return { status: res.status, body: await res.json() };
}

(async () => {
    console.log('--- test1: notify with subtitles ---');
    console.log(await call({ type: 'notify', audio_url: 'http://192.168.1.10:8000/reminder.ogg', subtitles: [{ start_ms: 0, text: '该吃药了' }] }));

    console.log('--- test2: invalid audio_url scheme ---');
    console.log(await call({ type: 'notify', audio_url: 'ftp://bad' }));

    console.log('--- test3: missing audio_url ---');
    console.log(await call({ type: 'notify' }));

    console.log('--- test4: invalid subtitles ---');
    console.log(await call({ type: 'notify', audio_url: 'http://ok/x.ogg', subtitles: [{ text: 'no start_ms' }] }));

    console.log('--- test5: unknown device ---');
    console.log(await call({ type: 'notify', audio_url: 'http://ok/x.ogg' }, 'nobody@@@00_11_22_33_44_55@@@36c98363-3656-43cb-a00f-8bced2391a90'));

    console.log('--- test6: unsupported type still rejected ---');
    console.log(await call({ type: 'tts', text: 'hi' }));
})();
