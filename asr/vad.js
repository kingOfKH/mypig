'use strict';

/**
 * Silero VAD 切分：把整轨音频按语音活动切成短句（单段最长 12s）。
 *
 * 与参考实现相比的两处改动：
 * 1. 返回 { startSample, samples } —— 必须保留起点才能换算成通话时间轴上的 startMs；
 * 2. 时间轴保持连续：这里只决定「哪些区间送去识别」，绝不裁剪或丢弃静音，
 *    存档 Opus 始终是完整连续的一轨。
 */

const fs = require('fs');
const config = require('./config');

const WINDOW_SIZE = config.vad.windowSize;

function createVad() {
    if (!fs.existsSync(config.vad.model)) {
        throw new Error(`VAD 模型缺失: ${config.vad.model}`);
    }
    const sherpa = require('sherpa-onnx-node');
    return new sherpa.Vad(
        {
            sileroVad: {
                model: config.vad.model,
                threshold: config.vad.threshold,
                minSilenceDuration: config.vad.minSilenceDuration,
                minSpeechDuration: config.vad.minSpeechDuration,
                windowSize: WINDOW_SIZE,
                maxSpeechDuration: config.vad.maxSpeechDuration,
            },
            sampleRate: config.sampleRate,
            numThreads: 1,
            provider: 'cpu',
            debug: 0,
        },
        // 环形缓冲需容纳最长段 + 余量
        30
    );
}

/**
 * @param {Float32Array} samples 16k mono
 * @param {(done:number,total:number)=>void} [onProgress]
 * @returns {Array<{startSample:number, samples:Float32Array}>}
 */
function splitByVad(samples, onProgress) {
    const vad = createVad();
    const segments = [];
    let fed = 0;
    for (let i = 0; i + WINDOW_SIZE <= samples.length; i += WINDOW_SIZE) {
        vad.acceptWaveform(samples.subarray(i, i + WINDOW_SIZE));
        fed = i + WINDOW_SIZE;
        while (!vad.isEmpty()) {
            const seg = vad.front();
            // pop() 之后原生缓冲可能被复用，必须拷贝成 JS 自己的数组再保存
            segments.push({ startSample: seg.start || 0, samples: Float32Array.from(seg.samples) });
            vad.pop();
        }
        if (onProgress && (i / WINDOW_SIZE) % 200 === 0) onProgress(fed, samples.length);
    }
    // 不足一个窗口的尾部补齐后再喂一次，避免最后最多 32ms 语音被丢掉
    if (fed < samples.length) {
        const tail = new Float32Array(WINDOW_SIZE);
        tail.set(samples.subarray(fed));
        vad.acceptWaveform(tail);
        while (!vad.isEmpty()) {
            const seg = vad.front();
            segments.push({ startSample: seg.start || 0, samples: Float32Array.from(seg.samples) });
            vad.pop();
        }
    }
    vad.flush();
    while (!vad.isEmpty()) {
        const seg = vad.front();
        // 这里同样必须拷贝：flush 出来的最后一段同样指向原生缓冲
        segments.push({ startSample: seg.start || 0, samples: Float32Array.from(seg.samples) });
        vad.pop();
    }
    if (onProgress) onProgress(samples.length, samples.length);
    return segments;
}

/**
 * 纯能量分段（Silero 的兜底/补充）。
 *
 * 真实手机通话经过系统 AEC/NS 后谱形被破坏，Silero 仍会漏掉整句正常说话；
 * 这里用「帧能量相对本底噪声」做第二路检测，只负责把 VAD 漏掉的、确实有声的区间补回来。
 */
function splitByEnergy(samples) {
    const FRAME = 320;          // 20ms
    const HANG = 12;            // 前后各 240ms 保护带
    const MERGE = 30;           // 合并小于 600ms 的间隙
    const MIN_FRAMES = 12;      // 至少 240ms 才算一段
    const MAX_FRAMES = 600;     // 单段最长 12s

    const n = Math.ceil(samples.length / FRAME);
    if (n === 0) return [];
    const levels = new Float32Array(n);
    for (let f = 0; f < n; f++) {
        const from = f * FRAME;
        const to = Math.min(from + FRAME, samples.length);
        let sum = 0;
        for (let i = from; i < to; i++) sum += samples[i] * samples[i];
        levels[f] = Math.sqrt(sum / Math.max(1, to - from));
    }
    const sorted = Array.from(levels).sort((a, b) => a - b);
    const noise = sorted[Math.floor(sorted.length * 0.2)] || 0;
    const threshold = Math.max(noise * 3.5, 0.004);

    const active = new Uint8Array(n);
    for (let f = 0; f < n; f++) {
        if (levels[f] >= threshold) {
            const from = Math.max(0, f - HANG);
            const to = Math.min(n - 1, f + HANG);
            for (let k = from; k <= to; k++) active[k] = 1;
        }
    }

    const regions = [];
    let f = 0;
    while (f < n) {
        if (!active[f]) { f++; continue; }
        const start = f;
        let last = f;
        while (f < n && active[f]) { last = f; f++; }
        const prev = regions[regions.length - 1];
        if (prev && start - prev.end < MERGE) prev.end = last;
        else regions.push({ start, end: last });
    }

    const out = [];
    for (const r of regions) {
        if (r.end - r.start < MIN_FRAMES) continue;
        let s = r.start;
        while (r.end - s > MAX_FRAMES) {
            out.push({ start: s, end: s + MAX_FRAMES });
            s += MAX_FRAMES;
        }
        out.push({ start: s, end: r.end });
    }
    return out.map((r) => ({
        startSample: r.start * FRAME,
        samples: samples.subarray(r.start * FRAME, Math.min((r.end + 1) * FRAME, samples.length)),
    }));
}

/**
 * 在长区间内部按「句子边界」切分（v5.0.0）。
 *
 * 旧版（v4.x）用 360ms 静音就切一刀，中文说话的词间换气/思考停顿常有 300~500ms，
 * 结果完整一句话被从中间截断，SenseVoice 看到半句 -> 识别错或幻觉。
 * 新版只在「足够长的停顿」处切，并给每段 2~10s 的舒适区：
 *   - 区间 <=10s：无论中间有无停顿都整段送入模型（短音频模型发挥最好的区间）；
 *   - 区间 >10s：在 [起点+2s, 起点+10s] 窗口内找最长的静音段作为切点；
 *     窗口内没有 >=600ms 的自然停顿时，退而在窗口内能量最低的一帧切开（兜底）。
 * 10s 上限相对 config 的 12s 硬上限留了 2s 余量，配合 worker 的 200ms padding 仍不越界。
 */
function splitAtValleys(samples, start, end) {
    const FRAME = 320;          // 20ms
    const PAUSE_FRAMES = 30;    // 600ms 以上的静音才视为句子边界
    const MIN_FRAMES = 100;     // 2s，切点搜索窗下沿
    const MAX_FRAMES = 500;     // 10s，切点搜索窗上沿（留 2s 余量给硬上限与 padding）

    const n = Math.ceil((end - start) / FRAME);
    if (n <= MAX_FRAMES) return [{ start, end }];   // 舒适区内：整段识别，绝不从中间截断

    const levels = new Float32Array(n);
    for (let f = 0; f < n; f++) {
        const from = start + f * FRAME;
        const to = Math.min(from + FRAME, end);
        let sum = 0;
        for (let i = from; i < to; i++) sum += samples[i] * samples[i];
        levels[f] = Math.sqrt(sum / Math.max(1, to - from));
    }
    const sorted = Array.from(levels).sort((a, b) => a - b);
    const speech = sorted[Math.floor(sorted.length * 0.9)] || 0;
    const gate = Math.max(speech * 0.12, 0.002);

    // 收集所有连续静音区间（相对本段语音电平的低谷线）
    const pauses = [];
    let f = 0;
    while (f < n) {
        if (levels[f] >= gate) { f++; continue; }
        const begin = f;
        while (f < n && levels[f] < gate) f++;
        pauses.push({ begin, end: f, len: f - begin });
    }

    // 栈式切分：只处理 >10s 的区间，优先在最长停顿处切，保证每段落在舒适区
    const pieces = [];
    const stack = [{ s: 0, e: n }];
    while (stack.length) {
        const { s, e } = stack.pop();
        if (e - s <= MAX_FRAMES) {
            pieces.push({ start: start + s * FRAME, end: start + e * FRAME });
            continue;
        }
        const ws = s + MIN_FRAMES;
        const we = Math.min(e, s + MAX_FRAMES);
        let best = null;
        for (const p of pauses) {
            if (p.begin >= ws && p.end <= we && p.len >= PAUSE_FRAMES) {
                if (!best || p.len > best.len) best = p;
            }
        }
        let cut;
        if (best) {
            cut = Math.floor((best.begin + best.end) / 2);
        } else {
            // 整段>10s 却找不到 600ms 停顿：只能在窗口内最低能量帧切开（不可避免的兜底）
            let minV = Infinity, minI = ws;
            for (let i = ws; i < we; i++) {
                if (levels[i] < minV) { minV = levels[i]; minI = i; }
            }
            cut = minI;
        }
        if (cut <= s || cut >= e) cut = Math.min(s + MAX_FRAMES, e - 1);
        stack.push({ s: cut, e });
        stack.push({ s, e: cut });
    }

    pieces.sort((a, b) => a.start - b.start);
    return pieces;
}

/**
 * 识别用切段：Silero 与能量检测取并集。
 *
 * 只做「取 Silero 段」会漏掉整句（实测 14s 通话只切出 4 个残句）；
 * 只做能量段又容易把句子边界放得太宽。两路取并集后，
 * 一句话既不会被 VAD 截断，也不会被切成两半重复识别。
 */
function splitForAsr(samples) {
    const silero = splitByVad(samples);
    const energy = splitByEnergy(samples);
    const intervals = [...silero, ...energy]
        .map((s) => ({ start: s.startSample, end: s.startSample + s.samples.length }))
        .sort((a, b) => a.start - b.start);

    const union = [];
    for (const iv of intervals) {
        const prev = union[union.length - 1];
        // 相邻不足 100ms 的区间直接并起来（同一句话被两路各切了一半）
        if (prev && iv.start - prev.end <= 1600) prev.end = Math.max(prev.end, iv.end);
        else union.push({ start: iv.start, end: iv.end });
    }

    const out = [];
    for (const iv of union) {
        // 并集后的长区间先按能量低谷切成句子，再做 12s 上限保护
        for (const piece of splitAtValleys(samples, iv.start, Math.min(iv.end, samples.length))) {
            let s = piece.start;
            const end = Math.min(piece.end, samples.length);
            while (end - s > MAX_SEGMENT_SAMPLES) {
                out.push({ startSample: s, samples: samples.subarray(s, s + MAX_SEGMENT_SAMPLES) });
                s += MAX_SEGMENT_SAMPLES;
            }
            out.push({ startSample: s, samples: samples.subarray(s, end) });
        }
    }
    return out;
}

const MAX_SEGMENT_SAMPLES = config.vad.maxSpeechDuration * config.sampleRate;

module.exports = { splitByVad, splitByEnergy, splitForAsr, createVad };
