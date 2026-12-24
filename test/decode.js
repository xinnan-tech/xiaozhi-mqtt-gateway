// 解码 verify-notify.js 抓到的 notify PUBLISH 报文
// 报文结构: [type/flags 1B][remaining-len 1B][topic-len 2B][topic][payload]
const h = '30c201001d646576696365732f7032702f61305f38355f65335f66345f34395f33347b2274797065223a226e6f74696679222c22617564696f5f75726c223a22687474703a2f2f3139322e3136382e312e31303a383030302f72656d696e6465722e6f6767222c227375627469746c6573223a5b7b2273746172745f6d73223a302c2274657874223a22e8afa5e59083e88dafe4ba86227d2c7b2273746172745f6d73223a313830302c2274657874223a22e59083e5ae8ce9a5ade5868de59083227d5d7d';
const b = Buffer.from(h, 'hex');
const topicLen = b.readUInt16BE(2);
const topic = b.toString('utf8', 4, 4 + topicLen);
const payload = b.toString('utf8', 4 + topicLen);
console.log('topic:', topic);
console.log('payload:', payload);
const j = JSON.parse(payload);
console.log('type:', j.type);
console.log('audio_url ok:', j.audio_url === 'http://192.168.1.10:8000/reminder.ogg');
console.log('sub[0]:', JSON.stringify(j.subtitles[0]));
console.log('sub[1]:', JSON.stringify(j.subtitles[1]));
const pass = j.type === 'notify'
    && j.audio_url === 'http://192.168.1.10:8000/reminder.ogg'
    && j.subtitles.length === 2
    && j.subtitles[0].start_ms === 0 && j.subtitles[0].text === '该吃药了'
    && j.subtitles[1].start_ms === 1800 && j.subtitles[1].text === '吃完饭再吃';
console.log(pass ? 'PASS' : 'FAIL');
process.exit(pass ? 0 : 1);
