// Render Figures 1-3 (the Mermaid blocks in report_v2_models.md) to PNG at 2x.
// Run from the repo root: node fyp/diagrams/render_flowcharts.js
// Uses the repo's Playwright Chromium; Mermaid 11 is loaded from the jsDelivr CDN.
const path = require('path');
const fs = require('fs');
const { chromium } = require(path.resolve('node_modules/playwright'));
const md = fs.readFileSync('fyp/diagrams/report_v2_models.md', 'utf8');
const blocks = [...md.matchAll(/```mermaid\n([\s\S]*?)```/g)].map(m => m[1]);
const names = ['fig1_model_a_pipeline', 'fig2_model_b_pipeline', 'fig3_model_c_pipeline_scope'];
if (blocks.length !== names.length) throw new Error(`expected ${names.length} Mermaid blocks, found ${blocks.length}`);
const esc = s => s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
const html = `<!doctype html><html><head><meta charset="utf-8"><style>body{background:#fff;margin:0}pre{margin:0;padding:24px;display:inline-block}</style></head><body>
${blocks.map((b,i)=>`<div><pre class="mermaid" id="m${i}">${esc(b)}</pre></div>`).join('')}
<script type="module">import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';
mermaid.initialize({startOnLoad:false});window.errs=[];
for(const el of document.querySelectorAll('.mermaid')){try{await mermaid.run({nodes:[el]})}catch(e){errs.push(String(e))}}
for(const s of document.querySelectorAll(".mermaid svg")){const v=s.viewBox.baseVal;s.style.maxWidth="none";s.setAttribute("width",v.width);s.setAttribute("height",v.height);}window.done=true;</script></body></html>`;
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 2200, height: 1400 }, deviceScaleFactor: 2 });
  await page.setContent(html);
  await page.waitForFunction(() => window.done, null, { timeout: 30000 });
  console.log('errors:', await page.evaluate(() => window.errs));
  for (let i = 0; i < blocks.length; i++) {
    await page.locator('#m' + i).screenshot({ path: `fyp/diagrams/png/${names[i]}.png` });
  }
  await browser.close();
})();
