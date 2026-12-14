// Six-digit authentication code fields ([data-otp], the "otp-field" partial). One real input — so screen readers
// announce a single field, paste works and the OS can autofill one-time codes — drawn as six boxes. The input keeps
// digits only (at most six), the boxes show which digit comes next, and the form submits itself once all six are in
// (the field's help text says so, WCAG 3.2.2).
const LEN = 6
// A sender code's field ([data-otp-alnum]) takes Crockford's base 32 (model.SenderCodeAlphabet): upper case, O read as
// 0 and I or L as 1, the dash and spaces dropped. It does not submit itself: the form has other fields to fill.
const ALNUM = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
function cleanAlnum(v) {
  let out = ''
  for (let c of v.toUpperCase()) {
    if (c === 'O') c = '0'
    else if (c === 'I' || c === 'L') c = '1'
    if (ALNUM.includes(c)) out += c
  }
  return out.slice(0, LEN)
}

// sync redraws the boxes for the input's value; call it after setting the value from a script.
export function sync(input) {
  const wrap = input.closest('.otp')
  if (!wrap) return
  const n = input.value.length
  wrap.querySelectorAll('.otp-box').forEach((box, i) => {
    box.classList.toggle('is-filled', i < n)
    box.classList.toggle('is-current', i === Math.min(n, LEN - 1))
  })
}

export default function () {
  // Capture phase: clean the value before Alpine's x-model reads it.
  document.addEventListener('input', (e) => {
    const el = e.target
    if (!(el instanceof HTMLInputElement) || !el.matches('[data-otp]')) return
    const alnum = el.matches('[data-otp-alnum]')
    const clean = alnum ? cleanAlnum(el.value) : el.value.replace(/\D/g, '').slice(0, LEN)
    if (clean !== el.value) el.value = clean
    sync(el)
    if (alnum) return
    if (clean.length < LEN) { delete el.dataset.submitted; return }
    if (el.dataset.submitted === clean || !el.form) return
    el.dataset.submitted = clean
    // after x-model has stored the value
    setTimeout(() => el.form.requestSubmit(), 0)
  }, true)
  // Values set by scripts (a cleared form, a fresh dialog) don't fire input: re-sync the boxes on focus.
  document.addEventListener('focusin', (e) => {
    const el = e.target
    if (el instanceof HTMLInputElement && el.matches('[data-otp]')) {
      if (el.value.length < LEN) delete el.dataset.submitted
      sync(el)
    }
  })
}
