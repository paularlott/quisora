// Finding an organization by name (server.find_org_by_name, on in the demo; acme allows it): the home page takes an
// organization's name and opens its sign-in page, remembers the organizations it found, and lets them be forgotten; an
// organization's administrators switch it on and off on its overview.
import { test, expect } from '@playwright/test'
import { signIn, apiCall, axe, fmt } from './helpers.mjs'

const API = '/api/orgs/acme'
const box = (page) => page.getByRole('textbox', { name: 'Organization', exact: true })
const choose = 'Choose your organization, or enter its name.'
const enter = "Enter your organization's name."

test.describe.configure({ mode: 'serial' })

test('the home page finds an organization by its name, and remembers it', async ({ page }) => {
  await signIn(page, 'none')
  await page.goto('/', { waitUntil: 'load' })
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await expect(box(page)).toBeFocused()
  await expect(page.getByText('Used in this browser')).toHaveCount(0)
  await expect(page.locator('#find-sub')).toHaveText(enter)

  // a name that finds no organization: said next to the box, which keeps focus
  await box(page).fill('no-such-org')
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.locator('#e-name')).toContainText('No organization is found')
  await expect(box(page)).toHaveAttribute('aria-invalid', 'true')
  await expect(box(page)).toBeFocused()

  // an address pasted from the application, in any case: its first label is the name
  await box(page).fill('https://ACME.example.com/home')
  await page.keyboard.press('Enter')
  await page.waitForURL(/\/o\/[^/]+\/login$/)
  await expect(page.getByText('Acme Corporation')).toBeVisible()

  // back on the home page: offered as a link to its sign-in page, with the box below
  await page.goto('/', { waitUntil: 'load' })
  const link = page.getByRole('link', { name: 'Acme Corporation' })
  await expect(link).toBeVisible()
  await expect(box(page)).toBeVisible()
  await expect(page.locator('#find-sub')).toHaveText(choose)
  const r = await axe(page, { include: 'main' })
  expect(r.violations.length, fmt(r.violations)).toBe(0)
  await link.click()
  await page.waitForURL(/\/o\/[^/]+\/login$/)

  // forgotten: the row and the list go, nothing is left to choose, and the box has focus
  await page.goto('/', { waitUntil: 'load' })
  await page.getByRole('button', { name: 'Forget Acme Corporation in this browser' }).click()
  await expect(page.getByRole('link', { name: 'Acme Corporation' })).toHaveCount(0)
  await expect(page.getByText('Used in this browser')).toHaveCount(0)
  await expect(page.locator('#find-sub')).toHaveText(enter)
  await expect(box(page)).toBeFocused()
  await page.reload({ waitUntil: 'load' })
  await expect(page.getByRole('link', { name: 'Acme Corporation' })).toHaveCount(0)
})

test('an administrator switches it off and on; browsers forget an organization switched off', async ({ page, browser }) => {
  // a visitor's browser that found acme by name
  const visitor = await browser.newPage()
  await visitor.goto('/', { waitUntil: 'load' })
  await box(visitor).fill('acme')
  await visitor.getByRole('button', { name: 'Continue' }).click()
  await visitor.waitForURL(/\/login$/)

  await signIn(page, 'admin')
  await page.goto('/admin/orgs/acme', { waitUntil: 'load' })
  const card = page.getByRole('region', { name: 'Home page' })
  const sw = card.getByRole('switch', { name: /Find this organization by its name/ })
  try {
    await expect(sw).toBeChecked()
    await expect(card.locator('code')).toHaveText('acme')
    const a = await axe(page, { include: 'main' })
    expect(a.violations.length, fmt(a.violations)).toBe(0)

    // off: saved at once, and the visitor's browser no longer offers it, nor finds it
    await sw.uncheck()
    await expect(page.getByText('The home page no longer finds this organization.')).toBeVisible()
    expect((await apiCall(page, 'GET', API)).find_by_name).toBe(false)
    await visitor.goto('/', { waitUntil: 'load' })
    await expect(visitor.getByRole('link', { name: 'Acme Corporation' })).toHaveCount(0)
    await box(visitor).fill('acme')
    await visitor.getByRole('button', { name: 'Continue' }).click()
    await expect(visitor.locator('#e-name')).toContainText('No organization is found')

    // on again
    await sw.check()
    await expect(page.getByText('The home page finds this organization by its name.')).toBeVisible()
    expect((await apiCall(page, 'GET', API)).find_by_name).toBe(true)
    await page.reload({ waitUntil: 'load' })
    await expect(sw).toBeChecked()
  } finally {
    await apiCall(page, 'PUT', `${API}/find-by-name`, { enabled: true })
    await visitor.close()
  }
})

test('a super admin switches it in the organization dialog too', async ({ page }) => {
  await signIn(page, 'super')
  await page.goto('/admin/orgs', { waitUntil: 'load' })
  try {
    await page.getByRole('button', { name: 'Edit Acme Corporation' }).click()
    const dlg = page.getByRole('dialog', { name: 'Edit organization' })
    const sw = dlg.getByRole('switch', { name: /Find this organization by its name/ })
    await expect(dlg.getByRole('group', { name: 'Home page' })).toBeVisible()
    await expect(sw).toBeChecked()
    await sw.uncheck()
    await dlg.getByRole('button', { name: 'Save changes' }).click()
    await expect(dlg).toBeHidden()
    expect((await apiCall(page, 'GET', API)).find_by_name).toBe(false)

    // the overview's switch follows
    await page.goto('/admin/orgs/acme', { waitUntil: 'load' })
    await expect(page.getByRole('region', { name: 'Home page' }).getByRole('switch', { name: /Find this organization/ })).not.toBeChecked()

    await page.goto('/admin/orgs', { waitUntil: 'load' })
    await page.getByRole('button', { name: 'Edit Acme Corporation' }).click()
    await sw.check()
    await dlg.getByRole('button', { name: 'Save changes' }).click()
    await expect(dlg).toBeHidden()
    expect((await apiCall(page, 'GET', API)).find_by_name).toBe(true)
  } finally {
    await apiCall(page, 'PUT', `${API}/find-by-name`, { enabled: true })
  }
})
