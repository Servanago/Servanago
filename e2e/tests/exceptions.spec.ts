import { test, expect } from '@playwright/test';
import { login, openRow, siteRow } from './helpers';

test('exceptions tab: narrow row, broad row needs the password, refusals, remove', async ({ page }) => {
  await login(page);
  await page.goto('/sites/new');
  await page.getByLabel('Hostnames').fill('exc.example.test');
  await page.getByLabel('Upstream host or IP').fill('192.168.1.25');
  await page.getByLabel('Upstream port').fill('8792');
  await page.getByRole('button', { name: 'Add site' }).click();

  await openRow(siteRow(page, /exc\.example\.test/)).then(row =>
    row.getByRole('link', { name: 'Edit' }).click());
  await page.locator('nav[aria-label="Site sections"]').getByRole('link', { name: 'Exceptions' }).click();
  await expect(page.getByText('No exceptions — every defence applies everywhere.')).toBeVisible();

  const add = async () => {
    const done = page.waitForResponse(r => r.url().endsWith('/exceptions') && r.request().method() === 'POST');
    await page.getByRole('button', { name: 'Add exception' }).click();
    return (await done).status();
  };

  // a path- and client-limited row saves without the password
  await page.locator('#exc-skip').selectOption('challenge');
  await page.locator('#exc-path').fill('/api');
  await page.locator('#exc-clients').fill('203.0.113.7');
  await page.locator('#exc-reason').fill('mobile app');
  expect(await add()).toBe(204);
  await expect(page.getByRole('row', { name: /Challenge/ })).toContainText('path /api');

  // a row with no path and no client limit is refused without the password
  await page.locator('#exc-skip').selectOption('ratelimit');
  await page.locator('#exc-path').fill('');
  await page.locator('#exc-clients').fill('');
  await page.locator('#exc-reason').fill('load test');
  expect(await add()).toBe(401);
  await expect(page.locator('#msg')).toHaveText('Wrong password.');
  await page.getByLabel('Your password').fill('e2e-pass');
  expect(await add()).toBe(204);
  await expect(page.getByRole('row', { name: /Rate limit/ })).toContainText('broad');

  // the panel's own paths cannot be skipped
  await page.locator('#exc-skip').selectOption('queue');
  await page.locator('#exc-path').fill('/__servanago/login');
  await page.locator('#exc-reason').fill('nope');
  expect(await add()).toBe(422);
  await expect(page.locator('#msg')).toContainText('panel or ACME');

  // remove both rows
  page.on('dialog', d => d.accept());
  for (const name of [/Rate limit/, /Challenge/]) {
    const done = page.waitForResponse(r => r.url().endsWith('/exceptions/delete'));
    await page.getByRole('row', { name }).getByRole('button', { name: 'Remove' }).click();
    expect((await done).status()).toBe(204);
    await page.waitForLoadState();
  }
  await expect(page.getByText('No exceptions — every defence applies everywhere.')).toBeVisible();
});
