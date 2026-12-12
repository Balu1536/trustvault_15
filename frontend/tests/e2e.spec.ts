import { test, expect } from '@playwright/test';

test.describe('TrustVault E2E Browser Security Verification (CAT-12)', () => {
  const password = 'StrongPassword!2026';
  const aliceEmail = `alice_${Date.now()}@trustvault.io`;
  const bobEmail = `bob_${Date.now()}@trustvault.io`;

  test('TC-12.1 to TC-12.4: Client storage cleanliness, view-only parity, live revocation, and read-only audit drawer', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    // 1. Register Bob
    await bobPage.goto('/login');
    await bobPage.getByRole('button', { name: 'Register' }).click();
    await bobPage.getByLabel('Work email').fill(bobEmail);
    await bobPage.getByLabel('Password').fill(password);
    await bobPage.getByRole('button', { name: 'Create account' }).click();
    await expect(bobPage.getByRole('heading', { name: 'My Documents' })).toBeVisible();

    // 2. Register Alice
    await alicePage.goto('/login');
    await alicePage.getByRole('button', { name: 'Register' }).click();
    await alicePage.getByLabel('Work email').fill(aliceEmail);
    await alicePage.getByLabel('Password').fill(password);
    await alicePage.getByRole('button', { name: 'Create account' }).click();
    await expect(alicePage.getByRole('heading', { name: 'My Documents' })).toBeVisible();

    // TC-12.1: Client storage cleanliness (zero tokens/secrets, HttpOnly cookie invisible to JS)
    const storageCheck = await alicePage.evaluate(() => ({
      localLen: window.localStorage.length,
      sessionLen: window.sessionStorage.length,
      docCookie: document.cookie,
    }));
    expect(storageCheck.localLen).toBe(0);
    expect(storageCheck.sessionLen).toBe(0);
    expect(storageCheck.docCookie).not.toContain('tv_session');

    // Alice uploads a file
    await alicePage.setInputFiles('#document-upload-input', {
      name: 'confidential_brief.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('Top Secret Q4 Financial Brief'),
    });
    await expect(alicePage.getByText('confidential_brief.txt')).toBeVisible();

    // Alice opens Share & Audit drawer and shares with Bob (VIEW only)
    await alicePage.getByRole('button', { name: 'Share', exact: true }).first().click();
    await alicePage.getByPlaceholder('colleague@trustvault.io').fill(bobEmail);
    await alicePage.getByLabel('Permission level').selectOption('VIEW');
    await alicePage.locator('form').getByRole('button', { name: 'Share' }).click();
    await expect(alicePage.getByText(bobEmail)).toBeVisible();

    // TC-12.4: Audit log table is strictly read-only and displays Chain Verified badge
    const auditSection = alicePage.getByTestId('audit-log-section');
    await expect(auditSection.getByText('Chain Verified')).toBeVisible();
    expect(await auditSection.locator('button').count()).toBe(0);
    expect(await auditSection.locator('input').count()).toBe(0);

    // 3. Bob refreshes My Documents -> opens Shared with me -> views document
    await bobPage.reload();
    await bobPage.getByRole('button', { name: /Shared with me/i }).click();
    await expect(bobPage.getByText('confidential_brief.txt')).toBeVisible();
    await bobPage.getByRole('link', { name: 'confidential_brief.txt' }).click();
    await expect(bobPage.getByText('Top Secret Q4 Financial Brief')).toBeVisible();

    // TC-12.2: Download button disabled in UI AND direct fetch(/download) returns 403
    const dlBtn = bobPage.getByRole('button', { name: 'Download' });
    await expect(dlBtn).toBeDisabled();

    const docUrl = bobPage.url();
    const docId = docUrl.split('/documents/')[1].split('/')[0];
    const fetchStatus = await bobPage.evaluate(async (id) => {
      const r = await fetch(`/api/documents/${id}/download`, { credentials: 'include' });
      return r.status;
    }, docId);
    expect(fetchStatus).toBe(403);

    // 4. TC-12.3: Alice revokes Bob -> Bob refreshes -> immediately sees Access revoked (403)
    await alicePage.getByRole('button', { name: 'Revoke', exact: true }).first().click();
    await bobPage.reload();
    await expect(bobPage.getByRole('heading', { name: 'Access revoked' })).toBeVisible();
    await expect(bobPage.getByText('Status: 403 Forbidden • Event logged')).toBeVisible();

    await aliceCtx.close();
    await bobCtx.close();
  });
});
