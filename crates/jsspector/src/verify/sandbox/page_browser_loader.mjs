// The other half of page_browser_hook.js, which registers it: Puppeteer as an ES module.
const CLASS = /\/puppeteer[^/]*\/lib\/(?:.*\/)?node\/PuppeteerNode\.js$/;

export async function load(url, context, nextLoad) {
  const loaded = await nextLoad(url, context);
  if (!CLASS.test(url.split('?')[0]) || loaded.format !== 'module' || loaded.source == null) return loaded;
  const source = typeof loaded.source === 'string' ? loaded.source : new TextDecoder().decode(loaded.source);
  return { ...loaded, source: `${source}\n;globalThis.__jssPuppeteer?.(PuppeteerNode);\n` };
}
