/** Public-network HTTPS transport for explicitly enabled domain access. */
import { z } from 'zod'
import { lookup } from 'node:dns/promises'
import { request } from 'node:https'
import { BlockList, isIP } from 'node:net'
import { Readable } from 'node:stream'

const fakeIpv4 = new BlockList()
fakeIpv4.addSubnet('198.18.0.0', 15, 'ipv4')
const denied = new BlockList()
for (const [address, prefix] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]] as const) denied.addSubnet(address, prefix)
const globalV6 = new BlockList()
globalV6.addSubnet('2000::', 3, 'ipv6')
for (const [address, prefix] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]] as const) denied.addSubnet(address, prefix, 'ipv6')
export function isPublicDomainAddress(address: string): boolean {
  return isIP(address) === 4 ? !denied.check(address, 'ipv4')
    : isIP(address) === 6 && globalV6.check(address, 'ipv6') && !denied.check(address, 'ipv6')
}
const dohMaxBytes = 16 * 1024
const dnsReply = z.object({
  Status: z.union([z.literal(0), z.literal(2)]),
  TC: z.literal(false).optional(),
  Question: z.tuple([z.object({ name: z.string().max(254), type: z.number() })]),
  Answer: z.array(z.object({ name: z.string().max(254), type: z.number(), data: z.string().max(254) })).max(32).default([]),
})
const dnsName = (name: string) => name.toLowerCase().replace(/\.$/, '')

function isPublicDnsName(name: string): boolean {
  return name.length <= 253 && name.includes('.') &&
    name.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) &&
    !/(?:^|\.)(?:alt|example|home\.arpa|internal|invalid|local|localhost|onion|test)$/.test(name)
}

async function resolveFakeIp(host: string, signal: AbortSignal): Promise<{ address: string; family: number }[]> {
  // Bootstrap independently of system DNS, which can also synthesize an address
  // for dns.google. The pinned IP still uses dns.google's SNI and certificate.
  const dnsSignal = AbortSignal.any([signal, AbortSignal.timeout(4000)])
  const resolved: { address: string; family: number }[] = []
  // Validate both families before connecting, keeping IPv4 first for the pinned address.
  for (const [type, family] of [[1, 4], [28, 6]] as const) {
    const query = new URLSearchParams({ name: host, type: String(type), edns_client_subnet: '0.0.0.0/0' })
    const url = new URL('https://dns.google/resolve?' + query)
    const response = await pinnedRequest(url, new Request(url, { headers: { accept: 'application/dns-json' } }),
      new ArrayBuffer(0), { address: '8.8.8.8', family: 4 }, dnsSignal)
    if (response.status !== 200 || !response.body) {
      await response.body?.cancel()
      throw new Error('resolver_unavailable')
    }
    const chunks: Buffer[] = []
    let length = 0
    const reader = response.body.getReader()
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      length += value.length
      if (length > dohMaxBytes) {
        await reader.cancel()
        throw new Error('unsafe_target')
      }
      chunks.push(Buffer.from(value))
    }
    const reply = dnsReply.safeParse(JSON.parse(Buffer.concat(chunks).toString('utf8')))
    if (!reply.success) throw new Error('unsafe_target')
    const { Status: status, Question: [question], Answer: records } = reply.data
    if (question.type !== type || dnsName(question.name) !== host) throw new Error('unsafe_target')
    if (status !== 0) throw new Error('unsafe_target')
    let owner = host
    const visited = new Set<string>()
    for (;;) {
      if (!isPublicDnsName(owner) || visited.has(owner)) throw new Error('unsafe_target')
      visited.add(owner)
      const matching = records.filter(record => dnsName(record.name) === owner)
      const aliases = matching.filter(record => record.type === 5)
      const answers = matching.filter(record => record.type === type)
      if (!aliases.length) {
        const addresses = answers.map(record => ({ address: record.data, family }))
        if (addresses.some(item => isIP(item.address) !== family || !isPublicDomainAddress(item.address))) throw new Error('unsafe_target')
        resolved.push(...addresses)
        break
      }
      if (aliases.length !== 1 || answers.length > 0) throw new Error('unsafe_target')
      owner = dnsName(aliases[0]!.data)
    }
  }
  dnsSignal.throwIfAborted()
  return resolved
}

/** Pin all public DNS answers before sending; no redirects, cookies, proxies or retry. */
export async function publicHttps(requestValue: Request, assertBeforeSend?: () => Promise<void>): Promise<Response> {
  const url = new URL(requestValue.url)
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || requestValue.headers.has('host')) throw new Error('unsafe_target')
  const signal = AbortSignal.any([requestValue.signal, AbortSignal.timeout(10000)])
  const host = url.hostname.replace(/^\[|\]$/gu, '')
  let addresses = await abortable(lookup(host, { all: true, verbatim: true }), signal)
  const name = dnsName(host)
  if (addresses.length && addresses.length <= 32 && !isIP(name) && isPublicDnsName(name)
    && addresses.every(item => isIP(item.address) === 4 && fakeIpv4.check(item.address, 'ipv4'))) {
    addresses = await resolveFakeIp(name, signal)
  }
  signal.throwIfAborted()
  if (!addresses.length || addresses.length > 32 || addresses.some(value => !isPublicDomainAddress(value.address))) throw new Error('unsafe_target')
  const selected = addresses[0]!
  const bytes = await requestValue.arrayBuffer()
  if (bytes.byteLength > 4 * 1024 * 1024) throw new Error('request_too_large')
  await assertBeforeSend?.()
  signal.throwIfAborted()
  return pinnedRequest(url, requestValue, bytes, selected, signal)
}

async function pinnedRequest(url: URL, requestValue: Request, bytes: ArrayBuffer,
  selected: { address: string; family: number }, signal: AbortSignal): Promise<Response> {
  return new Promise<Response>((resolve, reject) => {
    const outgoing = request(url, { method: requestValue.method, headers: Object.fromEntries(requestValue.headers), signal,
      agent: false, rejectUnauthorized: true, maxHeaderSize: 16384,
      lookup: (_host, options, callback) => {
        if (options.all) {
          // Node uses the array overload when automatic family selection is enabled.
          Reflect.apply(callback, undefined, [null, [selected]])
        } else callback(null, selected.address, selected.family)
      },
    }, incoming => {
      const headers = new Headers()
      for (const [name, value] of Object.entries(incoming.headers)) {
        if (Array.isArray(value)) for (const item of value) headers.append(name, item)
        else if (value !== undefined) headers.set(name, value)
      }
      const status = incoming.statusCode ?? 500
      if ([204, 205, 304].includes(status) || requestValue.method === 'HEAD') { incoming.resume(); resolve(new Response(null, { status, headers })); return }
      resolve(new Response(Readable.toWeb(incoming) as ReadableStream<Uint8Array>, { status, headers }))
    })
    outgoing.on('error', () => reject(new Error('network_failure')))
    outgoing.end(Buffer.from(bytes))
  })
}

/** Bound DNS waits without leaving a rejected lookup promise unobserved. */
async function abortable<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const abort = () => { signal.removeEventListener('abort', abort); reject(signal.reason) }
    signal.addEventListener('abort', abort, {once:true})
    promise.then(value => { signal.removeEventListener('abort', abort); resolve(value) }, error => { signal.removeEventListener('abort', abort); reject(error) })
    if (signal.aborted) abort()
  })
}
