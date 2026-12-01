// The person's own stream (GET /o/<org>/api-internal/account/events: Server-Sent Events), shared by every component
// on the page: it says when a record about them changed (a caller verification, an access request they made or one
// their approver groups decide), naming only the kind; the page fetches what changed through the account API. One
// connection per page, opened with the first subscriber and closed with the last.
import { accountApi } from './api.js'

const listeners = new Set() // {kinds: Set, fn}
let es = null

function emit(kind) {
  for (const l of [...listeners]) {
    if (kind === '*' || l.kinds.has(kind)) {
      try { l.fn() } catch (e) { console.error(e) }
    }
  }
}

function open() {
  try { es = new EventSource(accountApi('/events')) } catch { es = null; return }
  es.addEventListener('change', (e) => {
    let kind = '*'
    try { kind = JSON.parse(e.data).kind || '*' } catch { /* malformed: everyone looks again */ }
    emit(kind)
  })
  es.addEventListener('resync', () => emit('*')) // the stream was behind and missed some
  es.addEventListener('ended', () => { es.close(); es = null }) // signed out: the page's own calls say so
}

// ownStream(['callverification'], fn) calls fn when a record of one of kinds about the person changes (or the stream
// missed some), until the returned function is called.
export function ownStream(kinds, fn) {
  const l = { kinds: new Set(kinds), fn }
  listeners.add(l)
  if (!es) open()
  return () => {
    listeners.delete(l)
    if (listeners.size === 0 && es) { es.close(); es = null }
  }
}
