// Captures assets/architecture.png: the flow diagram from vericto.com, which
// shows where this proxy sits among the other ways to reach the engine.
//
// The diagram runs for about 25 s and then holds a still frame with one verdict
// of each kind on screen, which is the frame this takes. Capturing the page
// rather than drawing our own copy means the README cannot drift from what the
// product says.
//
//   npm i playwright && npx playwright install chromium
//   node assets/architecture-capture.js
//
// English is served at the root, so no locale handling is needed here.

const { chromium } = require('playwright');

(async () => {
  const browser = await chromium.launch(
    process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {},
  );
  const context = await browser.newContext({
    viewport: { width: 1800, height: 1000 },
    deviceScaleFactor: 2,
  });
  const page = await context.newPage();
  await page.goto('https://vericto.com/', { waitUntil: 'networkidle', timeout: 90_000 });

  const stage = page.locator('figure.flow .flow__stage');
  await stage.waitFor({ state: 'visible', timeout: 30_000 });
  await stage.scrollIntoViewIfNeeded();
  // The diagram pauses under the pointer, by design (WCAG 2.2.2).
  await page.mouse.move(5, 5);
  await page.waitForTimeout(29_000);

  await stage.screenshot({ path: 'assets/architecture.png' });
  await browser.close();
})();
