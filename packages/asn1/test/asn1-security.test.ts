import { describe, expect, it } from 'bun:test'
import { hexToBytes } from 'ts-security-utils'
import { asn1 } from '../src'

describe('ASN.1 DER parser security hardening', () => {
  it('blocks deeply nested ASN.1 DoS payloads exceeding maxDepth', () => {
    // Build 200 nested indefinite-length SEQUENCEs (30 80 ... 00 00)
    const depth = 200
    const payload = new Uint8Array(depth * 4)
    for (let i = 0; i < depth; i++) {
      payload[i * 2] = 0x30
      payload[i * 2 + 1] = 0x80
    }
    expect(() => asn1.fromDer(payload, { strict: false })).toThrow('Maximum ASN.1 nesting depth')
    expect(() => asn1.fromDer(payload, { strict: false, maxDepth: 16 })).toThrow('depth (16)')
  })

  it('rejects indefinite length encoding in strict DER mode while allowing it in BER mode', () => {
    const berSeq = hexToBytes('30800201010000')
    expect(() => asn1.fromDer(berSeq, { strict: true })).toThrow('Indefinite length')
    const parsed = asn1.fromDer(berSeq, { strict: false })
    expect(parsed.value.length).toBe(1)
  })

  it('rejects non-minimal DER length encodings (malleability protection)', () => {
    // Long form used for length 1 (< 128): 02 81 01 05
    expect(() => asn1.fromDer(hexToBytes('02810105'), { strict: true })).toThrow('Non-minimal')
    // Leading zero octet in long form length: 02 82 00 01 05
    expect(() => asn1.fromDer(hexToBytes('0282000105'), { strict: true })).toThrow('Non-minimal')
    // Reserved 0xFF length byte
    expect(() => asn1.fromDer(hexToBytes('02ff0105'), { strict: true })).toThrow('reserved')
    // > 4 length octets (overflow attempt): 02 85 00 00 00 00 01 05
    expect(() => asn1.fromDer(hexToBytes('0285000000000105'), { strict: true })).toThrow('exceeds 32-bit')
  })

  it('accepts Uint8Array directly in fromDer', () => {
    const der = new Uint8Array([0x02, 0x01, 0x2A])
    const parsed = asn1.fromDer(der)
    expect(asn1.derToInteger(parsed.value)).toBe(42)
  })

  it('rejects Invalid Date in dateToUtcTime and dateToGeneralizedTime', () => {
    expect(() => asn1.dateToUtcTime(new Date('not-a-date'))).toThrow(RangeError)
    expect(() => asn1.dateToGeneralizedTime(new Date('not-a-date'))).toThrow(RangeError)
  })
})
