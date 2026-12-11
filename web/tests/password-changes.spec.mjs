// Password expiry and asking for a new password: a super admin sets an organization's expiry in the organization
// dialog and its overview shows it; an administrator asks a user for a new password on their page (and stops asking);
// a sign-in held for a new password asks for one, with the reason, before it goes on.
import { test, expect } from '@playwright/test'
import { signIn, apiCall, axe, fmt, orgTab } from './helpers.mjs'

// Northwind, not acme: org-policy.spec.mjs changes acme's settings, and the two files may run at once.
const API = '/api/orgs/northwind'

test.describe.configure({ mode: 'serial' })

test('a super admin sets password expiry, and the overview shows it', async ({ page }) => {
  await signIn(page, 'super')
  await page.goto('/admin/orgs', { waitUntil: 'load' })
  const before = (await apiCall(page, 'GET', API)).settings
  try {
    await page.getByRole('button', { name: 'Edit Northwind Traders' }).click()
    const dlg = page.getByRole('dialog', { name: 'Edit organization' })
    await orgTab(dlg, 'Passwords')
    const days = dlg.getByLabel('Passwords expire after (days)')
    const skip = dlg.getByRole('switch', { name: /Not when a second factor is used/ })
    await expect(days).toHaveValue(String(before.password_max_age_days || ''))

    // empty: never, and the switch has nothing to apply to
    await days.fill('')
    await expect(skip).toBeDisabled()
    await days.fill('4000')
    await dlg.getByRole('button', { name: 'Save changes' }).click()
    await expect(dlg.locator('#e-password_max_age_days')).toContainText('between 1 and 3650')

    await days.fill('45')
    await expect(skip).toBeEnabled()
    await skip.uncheck()
    const r = await axe(page, { include: '#org-dialog' })
    expect(r.violations.length, fmt(r.violations)).toBe(0)
    await dlg.getByRole('button', { name: 'Save changes' }).click()
    await expect(dlg).toBeHidden()
    const s = (await apiCall(page, 'GET', API)).settings
    expect(s).toMatchObject({ password_max_age_days: 45, password_max_age_skip_mfa: false })
    expect(s.password_max_age_since, 'switched on now: the server records when').toBeTruthy()

    await page.goto('/admin/orgs/northwind', { waitUntil: 'load' })
    await expect(page.getByRole('region', { name: 'Sign-in' }).getByText('After 45 days')).toBeVisible()
  } finally {
    await apiCall(page, 'PATCH', API, { settings: { ...before } })
  }
})

test('an administrator asks a user for a new password, and stops asking', async ({ page }) => {
  await signIn(page, 'super')
  await page.goto('/admin/orgs/acme/users', { waitUntil: 'load' })
  await page.locator('#list-search').fill('linus')
  await page.getByRole('link', { name: 'Linus Torvalds' }).click()
  const card = page.getByRole('region', { name: 'Sign-in', exact: true })
  const ask = card.getByRole('button', { name: 'Ask for a new password' })
  const stop = card.getByRole('button', { name: 'Stop asking for a new password' })
  await expect(ask).toBeVisible()
  await expect(stop).toBeHidden()
  await expect(card).toContainText(/Expires .+\./) // acme's demo passwords expire after 90 days

  // cancelling the confirmation changes nothing
  await ask.click()
  const confirm = page.getByRole('dialog', { name: 'Ask for a new password?' })
  await expect(confirm).toContainText('Signing in with a passkey or a sign-in provider is not held up')
  await page.keyboard.press('Escape')
  await expect(confirm).toBeHidden()
  await expect(ask).toBeVisible()

  try {
    await ask.click()
    await confirm.getByRole('button', { name: 'Ask for a new password' }).click()
    await expect(page.getByText('They will choose a new password at their next sign-in.').first()).toBeVisible()
    await expect(card).toContainText('Must choose a new one at their next sign-in with it.')
    await expect(stop).toBeVisible()
    await expect(ask).toBeHidden()
    const r = await axe(page)
    expect(r.violations.length, fmt(r.violations)).toBe(0)
  } finally {
    if (await stop.isVisible()) await stop.click()
  }
  await expect(page.getByText('No longer asking for a new password.').first()).toBeVisible()
  await expect(ask).toBeVisible()
  await expect(card).not.toContainText('Must choose a new one')
})

test('a sign-in held for a new password asks for one before it goes on', async ({ page }) => {
  await signIn(page, 'none')
  await page.route('**/api-internal/login/password', (r) => r.fulfill({ status: 200, contentType: 'application/json',
    body: JSON.stringify({ step: 'new_password', ticket: 'np.stub', reason: 'expired' }) }))
  const sent = []
  await page.route('**/api-internal/login/new-password', (r) => {
    sent.push(r.request().postDataJSON())
    if (sent.length === 1) {
      return r.fulfill({ status: 422, contentType: 'application/json', body: JSON.stringify({ error: 'Choose a password you have not used just now.', field: 'password' }) })
    }
    return r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ next: '/healthz' }) })
  })
  await page.goto('/o/acme/login')
  await page.locator('#f-email').fill('alan@acme.example')
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.locator('#f-password').fill('stubbed password')
  await page.locator('#f-password').press('Enter')

  await expect(page.getByRole('heading', { name: 'Choose a new password' })).toBeVisible()
  await expect(page.getByText('Your password has expired. Choose a new one to finish signing in.')).toBeVisible()
  await expect(page.locator('#h-npassword')).toHaveText(/^At least \d+ characters\. Not the one you just used\.$/) // acme's length: org-policy.spec.mjs may be changing it
  await expect(page.locator('#f-npassword')).toBeFocused()
  const r = await axe(page)
  expect(r.violations.length, fmt(r.violations)).toBe(0)

  // the two must match, checked here
  await page.locator('#f-npassword').fill('tangerine-lighthouse-quarrel')
  await page.locator('#f-nconfirm').fill('something else entirely')
  await page.getByRole('button', { name: 'Save and sign in' }).click()
  await expect(page.locator('#e-nconfirm')).toHaveText('The passwords do not match.')
  expect(sent).toHaveLength(0)

  // the server's refusal lands on the new password field
  await page.locator('#f-nconfirm').fill('tangerine-lighthouse-quarrel')
  await page.getByRole('button', { name: 'Save and sign in' }).click()
  await expect(page.locator('#e-npassword')).toHaveText('Choose a password you have not used just now.')
  expect(sent[0]).toEqual({ ticket: 'np.stub', password: 'tangerine-lighthouse-quarrel' })

  await page.getByRole('button', { name: 'Save and sign in' }).click()
  await page.waitForURL('**/healthz')
  expect(sent).toHaveLength(2)
})
