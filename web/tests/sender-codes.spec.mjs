// Sender codes (docs/SENDER-CODES.md): Alan, of acme (where everyone may), makes a code for someone he writes to; they
// check it, signed out, on the server's Verify a sender page (reached from a sign-in page): verified once, then "already checked"; a wrong one does not
// verify. Alan withdraws another. A super admin sets who may in the organization dialog.
import { test, expect } from '@playwright/test'
import { signIn, axe, fmt, orgTab, apiCall } from './helpers.mjs'

const uniq = () => `r${Date.now().toString(36)}${Math.floor(Math.random() * 1e4)}@example.org`

async function makeCode(page, recipient, note) {
  await page.goto('/o/acme/account/sender-codes', { waitUntil: 'load' })
  await page.getByRole('combobox', { name: "Recipient's email address" }).fill(recipient)
  if (note) await page.getByLabel('What it is for').fill(note)
  await page.getByRole('button', { name: 'Make a code' }).click()
  const made = page.locator('#made')
  await expect(made).toBeVisible()
  const code = await made.locator('.code-tiles').getAttribute('data-code')
  expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z]{3}-[0-9A-HJKMNP-TV-Z]{3}$/)
  return { code, made }
}

test('sender codes: Alan makes a code, the recipient checks it once on the public page', async ({ page }) => {
  await signIn(page, 'user')
  await page.goto('/o/acme/account', { waitUntil: 'load' })
  await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Sender codes' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Sender codes' })).toBeVisible()
  await expect(page.locator('.page-sub')).toContainText('Verify a sender')

  // refused on the field: not an address
  await page.getByRole('combobox', { name: "Recipient's email address" }).fill('not an address')
  await page.getByRole('button', { name: 'Make a code' }).click()
  await expect(page.locator('#e-to')).not.toBeEmpty()

  const recipient = uniq()
  const { code, made } = await makeCode(page, recipient, 'Invoice 4471')
  await expect(made).toContainText(`For ${recipient}`)
  await expect(made).toContainText('Verify a sender')
  const sender = 'alan@acme.example'
  const row = page.getByRole('region', { name: 'Your codes' }).getByRole('row', { name: new RegExp(recipient) })
  await expect(row).toContainText('Live')
  await expect(row).toContainText('Invoice 4471')
  let r = await axe(page)
  expect(r.violations.length, fmt(r.violations)).toBe(0)

  // the recipient, signed out: typed loosely (lower case, no dash)
  // from the sign-in page they already know
  await signIn(page, 'none')
  await page.goto('/o/acme/login', { waitUntil: 'load' })
  await page.getByRole('link', { name: 'Verify a sender' }).click()
  await expect(page).toHaveURL(/\/verify$/)
  await expect(page.getByRole('heading', { level: 1, name: 'Verify a sender' })).toBeVisible()
  r = await axe(page)
  expect(r.violations.length, fmt(r.violations)).toBe(0)
  // a typing mistake first: not verified, and Try again keeps what was typed (the code is not used up)
  await page.getByLabel("Sender's email address").fill(sender)
  await page.getByLabel('Your email address').fill('x' + recipient)
  await page.locator('#f-code').fill(code.replace('-', '').toLowerCase())
  await page.getByRole('button', { name: 'Check' }).click()
  await expect(page.getByRole('heading', { name: 'Not verified' })).toBeVisible()
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByLabel("Sender's email address")).toHaveValue(sender)
  await expect(page.locator('#f-code')).toHaveValue(code.replace('-', ''))
  await page.getByLabel('Your email address').fill(recipient)
  await page.getByRole('button', { name: 'Check' }).click()
  await expect(page.getByRole('heading', { name: 'Verified' })).toBeVisible()
  await expect(page.locator('.sender-result.is-ok')).toContainText('Alan Turing')
  await expect(page.getByText('Invoice 4471')).toBeVisible()
  r = await axe(page)
  expect(r.violations.length, fmt(r.violations)).toBe(0)

  // once only
  await page.getByRole('button', { name: 'Check another message' }).click()
  await page.getByLabel("Sender's email address").fill(sender)
  await page.getByLabel('Your email address').fill(recipient)
  await page.locator('#f-code').fill(code)
  await page.getByRole('button', { name: 'Check' }).click()
  await expect(page.getByRole('heading', { name: 'Already checked' })).toBeVisible()

  // a code it is not
  await page.getByRole('button', { name: 'Check another message' }).click()
  await page.getByLabel("Sender's email address").fill(sender)
  await page.getByLabel('Your email address').fill(uniq())
  await page.locator('#f-code').fill(code)
  await page.getByRole('button', { name: 'Check' }).click()
  await expect(page.getByRole('heading', { name: 'Not verified' })).toBeVisible()

  // Alan's list says it was checked. Signed in, Sender codes is in his left menu (not the account menu): one page that
  // checks a code (his own address filled in) and makes them; /verify goes there
  await signIn(page, 'user')
  await page.goto('/o/acme/account', { waitUntil: 'load' })
  await page.getByRole('button', { name: 'Account menu' }).click()
  await expect(page.locator('#user-menu').getByRole('link', { name: 'Sender codes' })).toHaveCount(0)
  await page.keyboard.press('Escape')
  await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Sender codes' }).click()
  await expect(page).toHaveURL(/\/account\/sender-codes$/)
  const check = page.locator('section[aria-labelledby="check-h"]')
  await expect(check.getByRole('combobox', { name: 'Your email address' })).toHaveValue(sender)
  await expect(page.getByRole('button', { name: 'Make a code' })).toBeVisible()
  await page.goto('/verify', { waitUntil: 'load' })
  await expect(page).toHaveURL(/\/account\/sender-codes$/)
  await expect(page.getByRole('region', { name: 'Your codes' }).getByRole('row', { name: new RegExp(recipient) })).toContainText('Checked')
})

test('sender codes: a withdrawn code no longer verifies', async ({ page }) => {
  await signIn(page, 'user')
  const recipient = uniq()
  const { code } = await makeCode(page, recipient)
  const sender = 'alan@acme.example'
  const row = page.getByRole('region', { name: 'Your codes' }).getByRole('row', { name: new RegExp(recipient) })
  await row.getByRole('button', { name: `Withdraw the code for ${recipient}` }).click()
  await expect(page.locator('.toasts')).toContainText('Code withdrawn')
  await expect(row).toContainText('Withdrawn')
  await expect(row.getByRole('button', { name: /Withdraw/ })).toHaveCount(0)
  await signIn(page, 'none')
  await page.goto('/verify', { waitUntil: 'load' })
  await page.getByLabel("Sender's email address").fill(sender)
  await page.getByLabel('Your email address').fill(recipient)
  await page.locator('#f-code').fill(code)
  await page.getByRole('button', { name: 'Check' }).click()
  await expect(page.getByRole('heading', { name: 'Not verified' })).toBeVisible()
})

test('sender codes: addresses are suggested as they are typed, and any address can still be typed', async ({ page }) => {
  // acme suggests its people (uidemo): Alan types part of Grace's name and picks her address
  await signIn(page, 'user')
  await page.goto('/o/acme/account/sender-codes', { waitUntil: 'load' })
  const to = page.getByRole('combobox', { name: "Recipient's email address" })
  await to.fill('gra')
  const option = page.getByRole('option', { name: /grace@acme\.example/ })
  await expect(option).toBeVisible()
  await expect(option).toContainText('Grace Hopper')
  await option.click()
  await expect(to).toHaveValue('grace@acme.example')
  // never his own address: he cannot make a code for himself
  await to.fill('alan')
  await page.waitForTimeout(400)
  await expect(page.getByRole('option', { name: /alan@acme\.example/ })).toHaveCount(0)
  // typed in full, an address that matches no one: no list, and it is kept
  await to.fill('')
  await to.pressSequentially('someone@elsewhere.example', { delay: 10 })
  await page.waitForTimeout(400)
  await expect(page.locator('#l-to')).toBeHidden()
  await expect(page.locator('#l-to ~ .picker-none')).toBeHidden()
  await page.getByRole('button', { name: 'Make a code' }).click()
  await expect(page.locator('#made')).toContainText('someone@elsewhere.example')
  // on the check form, the sender field suggests too
  const check = page.locator('section[aria-labelledby="check-h"]')
  await check.getByRole('combobox', { name: "Sender's email address" }).fill('gra')
  await expect(check.getByRole('option', { name: /grace@acme\.example/ })).toBeVisible()
  const r = await axe(page)
  expect(r.violations.length, fmt(r.violations)).toBe(0)
  // the public page suggests nothing: a plain field
  await signIn(page, 'none')
  await page.goto('/verify', { waitUntil: 'load' })
  await expect(page.getByRole('combobox')).toHaveCount(0)
})

test('sender codes: who may make them is set in the organization dialog', async ({ page }) => {
  await signIn(page, 'super')
  await page.goto('/admin/orgs', { waitUntil: 'load' })
  await page.getByRole('button', { name: 'Edit Northwind Traders' }).click()
  const dlg = page.getByRole('dialog', { name: 'Edit organization' })
  await orgTab(dlg, 'Sender codes')
  const who = dlg.locator('#f-sender_codes')
  await expect(who).toHaveValue('off')
  await expect(dlg.getByRole('combobox', { name: 'Groups' })).toBeHidden()
  await who.selectOption('groups')
  await expect(dlg.getByRole('combobox', { name: 'Groups' })).toBeVisible()
  await dlg.getByRole('button', { name: 'Save changes' }).click() // groups mode with none chosen: refused on the field
  await expect(dlg.locator('#e-sc_group')).not.toBeEmpty()
  await who.selectOption('everyone')
  await dlg.getByLabel('Codes work for (days)').fill('31')
  await dlg.getByRole('button', { name: 'Save changes' }).click()
  await expect(dlg.locator('#e-sender_code_days')).not.toBeEmpty()
  await dlg.getByLabel('Codes work for (days)').fill('5')
  const r = await axe(page, { include: '#org-dialog' })
  expect(r.violations.length, fmt(r.violations)).toBe(0)
  try {
    await dlg.getByRole('button', { name: 'Save changes' }).click()
    await expect(dlg).toBeHidden()
    const o = await apiCall(page, 'GET', '/api/orgs/northwind')
    expect(o.settings.sender_codes).toBe('everyone')
    expect(o.settings.sender_code_days).toBe(5)
    await page.goto('/admin/orgs/northwind', { waitUntil: 'load' })
    await expect(page.getByText('Everyone may make them, working 5 days')).toBeVisible()
  } finally {
    const o = await apiCall(page, 'GET', '/api/orgs/northwind')
    await apiCall(page, 'PATCH', '/api/orgs/northwind', { settings: { ...o.settings, sender_codes: 'off', sender_code_groups: [], sender_code_days: 0 } })
  }
})
