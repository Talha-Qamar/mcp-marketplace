const { test, expect } = require('@playwright/test');
const { watchErrors } = require('./helpers');
const { policyVersion } = require('../../src/mcpsecure/ruleset.json');

// The E2E server seeds the bundled fixtures (MCS_SEED_FIXTURES=1, no network).
for (const [slug, verdict, analyzerText] of [
  ['weather-tools', 'PASS', 'AST taint analyzer'],
  // db-helper's description is preference manipulation: Model A holds it at REVIEW (policy-v8); without Model A it PASSes
  ['db-helper', process.env.MCS_ENABLE_MODEL_A === '0' ? 'PASS' : 'REVIEW', 'Model B'],
  ['docs-helper', 'REVIEW', 'AST taint analyzer'],
  ['shell-runner', 'FAIL', 'AST taint analyzer'],
]) {
  test(`scan page: ${slug} streams live stages and ends in ${verdict}`, async ({ page }) => {
    const errors = watchErrors(page);
    await page.goto('/scan');
    await page.fill('#server-slug-input', slug);
    await page.click('#scan-btn');

    const live = page.locator('#mcs-live-list');
    await expect(live).toContainText('Ingest: pin source', { timeout: 120_000 });
    await expect(page.locator('#verdict-content')).toContainText(verdict, { timeout: 120_000 });
    await expect(page.locator('#parse-content')).toContainText('MCP tool(s) found');
    await expect(page.locator('#analyzers-grid')).toContainText(analyzerText);
    await expect(page.locator('#policy-content')).toContainText(policyVersion);
    expect(errors).toEqual([]);
  });
}

test('scan page: the code analyzers are real, and Model A has its own card', async ({ page }) => {
  test.skip(process.env.MCS_ENABLE_MODEL_A === '0', 'Model A is turned off (MCS_ENABLE_MODEL_A=0)');
  await page.goto('/scan');
  await page.fill('#server-slug-input', 'weather-tools');
  await page.click('#scan-btn');
  await expect(page.locator('#verdict-content')).toContainText('PASS', { timeout: 120_000 });
  const ast = page.locator('.mcs-analyzer-card', { hasText: 'AST taint analyzer' });
  await expect(ast).toContainText('REAL ANALYSIS');
  await expect(page.locator('#analyzers-grid')).toContainText('Model A');
});

// FR-5.8: on REVIEW the Model C card appears, built from the scan record, and says it is advisory.
// Whether Model C is running (real or stub) or down, the card must be there and the verdict must not move.
test('scan page: a REVIEW scan shows the Model C card, marked advisory', async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto('/scan');
  await page.fill('#server-slug-input', 'docs-helper');
  await page.click('#scan-btn');
  await expect(page.locator('#verdict-content')).toContainText('REVIEW', { timeout: 120_000 });
  const card = page.locator('[data-testid="model-c-card"]');
  await expect(card).toBeVisible({ timeout: 60_000 });
  await expect(card).toContainText('Advisory: Model C never changes the verdict');
  expect(errors).toEqual([]);
});
