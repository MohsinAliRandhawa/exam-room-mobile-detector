// Camera inference worker: the COCO-SSD model runs HERE, on a separate
// thread, never on the page's main thread. The plain CPU backend on the
// main thread froze the whole page ("Page unresponsive", preview never
// painted, frames checked stayed 0) on MOON's Ubuntu laptop. In this
// worker even a slow check cannot freeze the preview or the buttons.
// Backend: WASM (SIMD build is picked automatically when the browser
// supports it; the .wasm files are bundled beside this file, offline),
// falling back to CPU inside the worker if WASM is unavailable.
importScripts('/model/tf.min.js', '/model/tf-backend-wasm.min.js',
              '/model/coco-ssd.min.js');

let model = null;
let backend = 'none';
let loadPromise = null;

async function loadModel(threads) {
  if (model) return model;
  if (loadPromise) return loadPromise;
  loadPromise = (async () => {
    const t0 = Date.now();
    postMessage({ type: 'stage', stage: 'starting WASM backend (worker thread)' });
    try {
      tf.wasm.setWasmPaths('/model/');
      // Two of these workers run in parallel; cap each one's WASM
      // threads so they share the CPU instead of fighting over it.
      if (tf.wasm.setThreadsCount) tf.wasm.setThreadsCount(threads || 2);
      await tf.setBackend('wasm');
      await tf.ready();
      if (tf.getBackend() !== 'wasm') throw new Error('wasm backend not active');
    } catch (e) {
      // Still inside the worker, so CPU here cannot freeze the page.
      postMessage({ type: 'stage', stage: 'WASM unavailable, using CPU in worker' });
      await tf.setBackend('cpu');
      await tf.ready();
    }
    backend = tf.getBackend();
    postMessage({ type: 'stage', stage: 'loading model weights (lite, 18 MB)' });
    model = await cocoSsd.load({ base: 'lite_mobilenet_v2', modelUrl: '/model/model.json' });
    // Warm up now so the first real phone check is not the slow one.
    try { await model.detect(new ImageData(256, 192), 1, 0.08); } catch (e) {}
    postMessage({ type: 'ready', backend: backend,
                  secs: Math.round((Date.now() - t0) / 1000) });
    return model;
  })();
  loadPromise.catch(() => { loadPromise = null; });
  return loadPromise;
}

onmessage = async (e) => {
  const msg = e.data || {};
  try {
    if (msg.type === 'load') {
      await loadModel(msg.threads);
    } else if (msg.type === 'detect') {
      const m = await loadModel();
      const img = new ImageData(new Uint8ClampedArray(msg.buffer),
                                msg.width, msg.height);
      const t0 = performance.now();
      const raw = await m.detect(img, 3, msg.minScore || 0.08);
      // Mobile-only: no person or any other class ever leaves here.
      const preds = raw.filter(x => x.class === 'cell phone');
      postMessage({ type: 'result', id: msg.id, preds: preds,
                    backend: backend, ms: performance.now() - t0 });
    }
  } catch (err) {
    postMessage({ type: 'error', id: msg.id || null,
                  message: String(err && err.message || err) });
  }
};
