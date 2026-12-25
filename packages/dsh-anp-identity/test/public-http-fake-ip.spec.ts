import { EventEmitter } from 'node:events'
import { Readable } from 'node:stream'
import { afterEach, expect, it, vi } from 'vitest'
import { privateMode } from '../src/private-mode.js'
import { publicHttps } from '../src/public-http.js'

const network = vi.hoisted(() => ({ lookup: vi.fn(), send: vi.fn() }))
vi.mock('node:dns/promises', () => ({ lookup: network.lookup }))
vi.mock('node:https', () => ({ request: network.send }))
afterEach(() => { vi.resetAllMocks() })

it('uses POSIX privacy bits only on platforms with meaningful mode bits', () => {
  expect(privateMode(0o666, 'win32')).toBe(true)
  expect(privateMode(0o700, 'linux')).toBe(true)
  expect(privateMode(0o644, 'linux')).toBe(false)
  expect(privateMode(0o777, 'darwin')).toBe(false)
})

const hostname = 'service.example.com'
const target = () => new Request('https://' + hostname + '/catalog', { headers: { authorization: 'test-only' } })
function resolver(ip: string) {
  network.lookup.mockResolvedValue([{ address: '198.18.1.11', family: 4 }])
  network.send.mockImplementation((url, options, callback) => {
    const request = new EventEmitter()
    return Object.assign(request, { end() {
      const type = Number(url.searchParams.get('type'))
      const question = { name: hostname + '.', type }
      const body = type ? JSON.stringify({ Status: 0, Question: [question],
        Answer: type === 1 ? [{ ...question, data: ip }] : [] }) : 'ok'
      callback(Object.assign(Readable.from([Buffer.from(body)]), { statusCode: 200, headers: {} }))
    } })
  })
}

it('isolates resolver headers, verifies TLS and pins only the validated result', async () => {
  resolver('93.184.216.34')
  const guard = vi.fn(async () => { expect(network.send).toHaveBeenCalledTimes(2) })
  expect(await (await publicHttps(target(), guard)).text()).toBe('ok')
  expect(guard).toHaveBeenCalledOnce()
  expect(network.send).toHaveBeenCalledTimes(3)
  for (const [url, options] of network.send.mock.calls) {
    const dns = url.hostname === 'dns.google'
    expect(options.headers.authorization).toBe(dns ? undefined : 'test-only')
    expect(options.rejectUnauthorized).toBe(true)
    options.lookup(url.hostname, {}, (_: unknown, address: string) =>
      expect(address).toBe(dns ? '8.8.8.8' : '93.184.216.34'))
  }
})

it('rejects private resolver answers before dispatch', async () => {
  resolver('127.0.0.1')
  await expect(publicHttps(target())).rejects.toThrow('unsafe_target')
  expect(network.send).toHaveBeenCalledTimes(1)
})

it('never resolves a mixed private answer through a public resolver', async () => {
  network.lookup.mockResolvedValue([{ address: '198.18.0.1', family: 4 }, { address: '10.0.0.1', family: 4 }])
  await expect(publicHttps(target())).rejects.toThrow('unsafe_target')
  expect(network.send).not.toHaveBeenCalled()
})
