// Sender codes (docs/SENDER-CODES.md). Sender codes, the sender's page: make a code for a recipient's address (after
// confirming it is you: withReauth), copy it with a line saying how to check it, see your codes and withdraw a live
// one. Verify a sender, the public page linked from every sign-in page: enter the sender's address, your own and the
// code, and see who sent it, or that it does not verify.
import { ApiError, accountApi, get, post } from '../lib/api.js'
import { formMixin } from '../lib/form.js'
import { toast, announce } from '../lib/announce.js'
import { mix } from '../lib/mix.js'
import { fmtDateTime } from '../lib/format.js'
import { refetchOnReturn } from '../lib/live.js'
import { ownStream } from '../lib/ownstream.js'
import { withReauth } from './account.js'
import { comboMixin } from '../lib/combo.js'
import { sync as syncOtp } from '../lib/otp.js'

const STATES = {
  live: { stateText: 'Live', badgeClass: 'badge badge-success' },
  used: { stateText: 'Checked', badgeClass: 'badge badge-plain' },
  revoked: { stateText: 'Withdrawn', badgeClass: 'badge badge-plain' },
  expired: { stateText: 'Ran out', badgeClass: 'badge badge-plain' },
}

// spoken reads a code out a character at a time (a screen reader would read "K7M" as a word).
const spoken = (code) => code.replace('-', '').split('').join(' ')

// addresses suggested as they are typed (the Sender codes page): the person's own recipients, and their organization's
// people where it suggests them; whatever is typed is kept, as the suggestions only save typing
function addressSource(skipOwn) {
  return {
    free: true,
    search(q) {
      if (q.length < 2) return Promise.resolve([])
      const el = document.querySelector('[data-my-email]')
      const me = el ? el.dataset.myEmail.toLowerCase() : ''
      return get(accountApi('/sender-codes/addresses') + '?q=' + encodeURIComponent(q))
        .then((r) => r.items.filter((a) => !(skipOwn && a.email.toLowerCase() === me)) // no code for yourself
          .map((a) => ({ value: a.email, label: a.email, detail: a.name || 'You sent a code here before' })))
    },
  }
}

export default function (Alpine) {
  // ---- Sender codes (the sender) -----------------------------------------------------------------------------
  Alpine.data('senderCodes', () => mix(formMixin(), comboMixin({ to: addressSource(true) }), {
    codes: [], made: null, loadError: '', loaded: false,
    init() {
      this.resetForm({ to: '', note: '' })
      this.load()
      refetchOnReturn(() => this.load())
      this._unstream = ownStream(['sendercode'], () => this.load()) // a code checked shows as soon as it is
    },
    destroy() { if (this._unstream) this._unstream() },
    async load() {
      try {
        const r = await get(accountApi('/sender-codes'))
        this.codes = r.items.map((c) => ({ ...c, ...(STATES[c.state] || { stateText: c.state, badgeClass: 'badge badge-plain' }),
          live: c.state === 'live', madeText: fmtDateTime(c.created), untilText: fmtDateTime(c.expires),
          usedText: c.state === 'used' ? `Checked ${fmtDateTime(c.used_at)}` : '',
          revokeLabel: `Withdraw the code for ${c.recipient}` }))
        this.loadError = ''
      } catch (e) { this.loadError = e.message } finally { this.loaded = true }
    },
    get hasLoadError() { return !!this.loadError },
    get hasCodes() { return this.codes.length > 0 },
    get noCodes() { return this.loaded && !this.loadError && this.codes.length === 0 },
    get hasMade() { return !!this.made },
    get makeLabel() { return this.busy ? 'Making…' : 'Make a code' },
    get madeCode() { return this.made ? this.made.code : '' },
    get madeSpoken() { return this.made ? spoken(this.made.code) : '' },
    // the code as tiles: three, a dash, three
    get madeTiles() { return this.made ? this.made.code.split('').map((c, i) => ({ k: i, c, dash: c === '-' })) : [] },
    get madeTo() { return this.made ? this.made.recipient : '' },
    get madeUntil() { return this.made ? fmtDateTime(this.made.expires) : '' },
    // the make form's address is "to" (the check form on the same page has its own recipient)
    errorKey(f) { return f === 'recipient' ? 'to' : f },
    async make(e) {
      const opener = e && e.submitter
      const res = await this.run(() => withReauth(Alpine, () => post(accountApi('/sender-codes'), { recipient: this.form.to, note: this.form.note }), opener, this))
      if (!res) return
      this.made = { ...res.sender_code, code: res.code }
      this.resetForm({ to: '', note: '' })
      this.comboSet('to', '')
      announce(`Code made for ${this.made.recipient}: ${spoken(res.code)}`)
      this.load()
      this.$nextTick(() => { const h = document.getElementById('made-h'); if (h) h.focus() })
    },
    async copyMessage() {
      try {
        await navigator.clipboard.writeText(this.made.code)
        toast('Code copied.')
      } catch { toast('Copying is not allowed here: type the code instead.', 'error') }
    },
    another() {
      this.made = null
      this.$nextTick(() => { const f = document.getElementById('f-to'); if (f) f.focus() })
    },
    async revoke(e) {
      const id = e.currentTarget.dataset.id
      try {
        await post(accountApi(`/sender-codes/${encodeURIComponent(id)}/revoke`))
        if (this.made && this.made.id === id) this.made = null
        toast('Code withdrawn: it no longer verifies.')
        this.load()
      } catch (err) { toast(err.message, 'error') }
    },
  }))

  // ---- Verify a sender (anyone) ------------------------------------------------------------------------------
  Alpine.data('verifySender', () => mix(formMixin(), comboMixin({ sender: addressSource(false), recipient: addressSource(false) }), {
    result: null, me: '', api: '', account: false,
    // signed in (the account's own page), the address the message came to is most likely their own: filled in, and they
    // can change it (a shared address, such as a team's)
    init() {
      const d = this.$el.dataset
      this.me = d.me || ''; this.api = d.api; this.account = 'account' in d
      this.resetForm({ sender: '', recipient: this.me, code: '' })
      if (this.account) { this.comboSet('sender', ''); this.comboSet('recipient', this.me, this.me) }
    },
    get checkLabel() { return this.busy ? 'Checking…' : 'Check' },
    get showForm() { return !this.result },
    get isVerified() { return !!this.result && this.result.verified },
    get isUsed() { return !!this.result && !this.result.verified && !!this.result.used_at },
    get isNotVerified() { return !!this.result && !this.result.verified && !this.result.used_at },
    get fromName() { return this.result ? this.result.sender_name || '' : '' },
    get fromEmail() { return this.result ? this.result.sender_email || '' : '' },
    get fromOrg() { return this.result ? this.result.sender_org_name || '' : '' },
    get madeText() { return this.result ? fmtDateTime(this.result.created) : '' },
    get note() { return this.result ? this.result.note || '' : '' },
    get usedText() {
      return this.result ? `This code was already checked, ${fmtDateTime(this.result.used_at)}. If that wasn’t you, don’t trust the message.` : ''
    },
    async check() {
      if ((this.form.code || '').length !== 6) {
        this.setErrors(new ApiError(422, { error: 'Enter the 6 letters and digits you were given.', field: 'code' }))
        return
      }
      const res = await this.run(() => post(this.api, this.form))
      if (!res) return
      this.result = res
      announce(res.verified ? `Verified: the message is from ${res.sender_name}.` : 'Not verified.', 'assertive')
      const id = this.isVerified ? 'result-h' : this.isUsed ? 'result-h-used' : 'result-h-not'
      this.$nextTick(() => { const h = document.getElementById(id); if (h) h.focus() })
    },
    // back to the form as it was typed, to fix a mistake: a check that did not match uses nothing up
    retry() {
      this.result = null
      this.$nextTick(() => {
        const c = document.getElementById('f-code')
        if (c) syncOtp(c) // the boxes show the code still there
        const f = document.getElementById('f-sender'); if (f) { f.focus(); f.select() }
      })
    },
    again() {
      this.result = null
      this.resetForm({ sender: '', recipient: this.me, code: '' })
      if (this.account) { this.comboSet('sender', ''); this.comboSet('recipient', this.me, this.me) }
      this.$nextTick(() => { const f = document.getElementById('f-sender'); if (f) f.focus() })
    },
  }))
}
