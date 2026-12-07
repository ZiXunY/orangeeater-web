#!/usr/bin/env node
// ==========================================
// encrypt.js —— 把 index.src.html（明文，不提交）加密生成 index.html（密文，提交到 GitHub）
//
// 用法（在网站文件夹里）：  node encrypt.js
//
// 做了什么：
//   1. 读取 index.src.html 里 /*CHAR_DB_BEGIN*/ 与 /*CHAR_DB_END*/ 之间的 charDatabase
//   2. 每个角色：坐标 x/y 与称谓 rel_en/rel_zh 保持公开；
//      姓名、简介、生平、生卒年等其余字段打包成 JSON，
//      用 "出生地|出生年|死亡年" 经 PBKDF2-SHA256 派生的 AES-256-GCM 密钥加密
//   3. 正确答案（bp/by/dy）不写入输出；年份下拉框选项单独以公开列表输出
//   4. 逐个解密自检 + 检查输出里没有残留明文，然后写出 index.html
//
// 只依赖 Node 自带模块（需要 Node 18 或更新版本）
// ==========================================

const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');
const subtle = webcrypto.subtle;

const SRC = path.join(__dirname, 'index.src.html');
const OUT = path.join(__dirname, 'index.html');

// 迭代次数越高，暴力穷举越慢，但玩家每次解锁也越慢（30 万次：电脑约 0.1–0.3 秒，手机约 0.5–1 秒）
const ITERATIONS = 300000;

const BEGIN = '/*CHAR_DB_BEGIN*/';
const END = '/*CHAR_DB_END*/';

// 公开字段：画热区与显示称谓需要。其余字段（包括以后新加的）默认全部加密
const PUBLIC_FIELDS = ['x', 'y', 'rel_en', 'rel_zh'];
// 答案字段：只用来生成密钥，不写进输出（by/dy 会另外放进密文里，用于显示生卒年）
const ANSWER_FIELDS = ['bp', 'by', 'dy'];

function fail(msg) { console.error(`[encrypt] 错误：${msg}`); process.exit(1); }
const b64 = (bytes) => Buffer.from(bytes).toString('base64');

async function deriveKey(answer, salt) {
    const baseKey = await subtle.importKey('raw', new TextEncoder().encode(answer), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
        baseKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function main() {
    if (!fs.existsSync(SRC)) fail(`找不到 ${path.basename(SRC)}（明文源文件应和本脚本放在同一文件夹）`);
    const src = fs.readFileSync(SRC, 'utf8');
    const eol = src.includes('\r\n') ? '\r\n' : '\n';

    const b = src.indexOf(BEGIN), e = src.indexOf(END);
    if (b < 0 || e < 0 || e < b) fail(`源文件里找不到 ${BEGIN} … ${END} 标记`);
    if (src.indexOf(BEGIN, b + 1) >= 0 || src.indexOf(END, e + 1) >= 0) fail('标记出现了不止一次');

    const block = src.slice(b + BEGIN.length, e);
    let charDatabase;
    try {
        charDatabase = new Function(`${block}\nreturn charDatabase;`)();
    } catch (err) {
        fail(`charDatabase 解析失败（检查是否有语法错误）：${err.message}`);
    }

    const ids = Object.keys(charDatabase);
    if (ids.length === 0) fail('charDatabase 是空的');
    if (charDatabase[ids[0]].ct) fail('源文件里的数据已经是密文了——请运行在明文的 index.src.html 上');

    const encrypted = {};
    const birthYears = new Set(), deathYears = new Set();

    for (const id of ids) {
        const c = charDatabase[id];
        for (const f of [...ANSWER_FIELDS, ...PUBLIC_FIELDS]) {
            if (c[f] === undefined || c[f] === '') fail(`角色 "${id}" 缺少字段 ${f}`);
        }
        const answer = `${c.bp}|${c.by}|${c.dy}`;
        if (answer.split('|').length !== 3) fail(`角色 "${id}" 的答案里不能含有 "|"`);
        birthYears.add(String(c.by));
        deathYears.add(String(c.dy));

        const secret = { by: c.by, dy: c.dy };
        const pub = {};
        for (const [k, v] of Object.entries(c)) {
            if (PUBLIC_FIELDS.includes(k)) pub[k] = v;
            else if (!ANSWER_FIELDS.includes(k)) secret[k] = v;
        }

        const salt = webcrypto.getRandomValues(new Uint8Array(16));
        const iv = webcrypto.getRandomValues(new Uint8Array(12));
        const key = await deriveKey(answer, salt);
        const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key,
            new TextEncoder().encode(JSON.stringify(secret))));

        // 自检：用同样的答案能解开，且内容一致
        const check = JSON.parse(new TextDecoder().decode(await subtle.decrypt({ name: 'AES-GCM', iv }, key, ct)));
        if (JSON.stringify(check) !== JSON.stringify(secret)) fail(`角色 "${id}" 解密自检失败`);

        encrypted[id] = { ...pub, s: b64(salt), iv: b64(iv), ct: b64(ct) };
        process.stdout.write('.');
    }
    process.stdout.write('\n');

    const meta = {
        iter: ITERATIONS,
        by: [...birthYears].sort(),
        dy: [...deathYears].sort(),
    };

    const generated = [
        '',
        '        // ⚠ 以下数据由 encrypt.js 自动生成（密文）。要修改角色内容，请改 index.src.html 后重新运行 node encrypt.js',
        `        const charDatabase = ${JSON.stringify(encrypted, null, 1).replace(/\n/g, '\n        ')};`,
        `        const PUBLIC_META = ${JSON.stringify(meta)};`,
        '        ',
    ].join('\n').replace(/\n/g, eol);

    const out = src.slice(0, b) + generated + src.slice(e + END.length);

    // 泄露检查：私密字段的明文片段不应出现在输出里
    for (const id of ids) {
        const c = charDatabase[id];
        for (const k of ['name_en', 'name_zh', 'sum_en', 'sum_zh', 'bio_en', 'bio_zh']) {
            if (typeof c[k] !== 'string') continue;
            const frag = c[k].replace(/<[^>]*>/g, ' ').trim().slice(0, 40).trim();
            // 很短的姓名（如 "Mother"）可能本来就出现在页面别处，只检查较长片段
            // 与公开称谓重合的（例如 name_en 就是 rel_en 的一部分）不算泄露
            const inPublic = PUBLIC_FIELDS.some((f) => String(c[f]).includes(frag));
            if (frag.length >= 12 && !inPublic && out.includes(frag)) fail(`输出里仍能找到角色 "${id}" 的 ${k} 明文：「${frag}」`);
        }
    }
    if (/"bio_(en|zh)"\s*:/.test(out) || /"bp"\s*:/.test(out)) fail('输出里仍有明文字段名 bio_en / bp');

    fs.writeFileSync(OUT, out, 'utf8');
    console.log(`[encrypt] 完成：${ids.length} 个角色已加密 → ${path.basename(OUT)}（PBKDF2 ${ITERATIONS} 次）`);
}

main().catch((err) => fail(err.stack || err.message));
