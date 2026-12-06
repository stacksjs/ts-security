import { asn1 } from 'ts-asn1'
import { decode, encode, pem } from 'ts-pem'
import { rsa } from 'ts-rsa'
import { createBuffer } from 'ts-security-utils'
import { inspectCertificate, inspectPublicKeyPem } from './inspect'
import {
  createCsr,
  createSelfSignedCertificate,
  issueCertificate,
  verifyCertificateChain,
  verifyCertificateSignature,
  verifyCsrSignature,
} from './x509'

interface CustomError extends Error {
  headerType?: string
}

/**
 * Converts an RSA private key from PEM format.
 *
 * @param pem the PEM-formatted private key.
 *
 * @return the private key.
 */
export function privateKeyFromPem(pem: string): any {
  const messages = decode(pem)
  if (messages.length === 0) {
    throw new Error('Could not convert private key from PEM; no valid PEM block found.')
  }
  const msg = messages[0]

  if (msg.type !== 'PRIVATE KEY' && msg.type !== 'RSA PRIVATE KEY') {
    const error: CustomError = new Error('Could not convert private key from PEM; PEM header type is not "PRIVATE KEY" or "RSA PRIVATE KEY".')
    error.headerType = msg.type
    throw error
  }

  if (msg.procType && msg.procType.type === 'ENCRYPTED') {
    throw new Error('Could not convert private key from PEM; PEM is encrypted.')
  }

  // convert DER to ASN.1 object
  const obj = asn1.fromDer(createBuffer(msg.body))

  return rsa.privateKeyFromAsn1(obj)
};

/**
 * Converts an RSA private key to PEM format.
 *
 * @param key the private key.
 * @param maxline the maximum characters per line, defaults to 64.
 *
 * @return the PEM-formatted private key.
 */
export function privateKeyToPem(key: any, maxline = 64): string {
  // convert to ASN.1, then DER, then PEM-encode
  const msg = {
    type: 'RSA PRIVATE KEY',
    body: asn1.toDer(rsa.privateKeyToAsn1(key)).getBytes() as unknown as Uint8Array,
    procType: null,
    contentDomain: null,
    dekInfo: null,
    headers: [],
  }

  return pem.encode(msg, { maxline })
};

/**
 * Converts a PrivateKeyInfo to PEM format.
 *
 * @param pki the PrivateKeyInfo.
 * @param maxline the maximum characters per line, defaults to 64.
 *
 * @return the PEM-formatted private key.
 */
export function privateKeyInfoToPem(pki: any, maxline = 64): string {
  // convert to DER, then PEM-encode
  const msg = {
    type: 'PRIVATE KEY',
    body: asn1.toDer(pki).getBytes() as unknown as Uint8Array,
    procType: null,
    contentDomain: null,
    dekInfo: null,
    headers: [],
  }

  return encode(msg, { maxline })
};

export interface PKI {
  privateKeyFromPem: typeof privateKeyFromPem
  privateKeyToPem: typeof privateKeyToPem
  privateKeyInfoToPem: typeof privateKeyInfoToPem
  inspectPublicKeyPem: typeof inspectPublicKeyPem
  inspectCertificate: typeof inspectCertificate
  createSelfSignedCertificate: typeof createSelfSignedCertificate
  issueCertificate: typeof issueCertificate
  createCsr: typeof createCsr
  verifyCertificateSignature: typeof verifyCertificateSignature
  verifyCsrSignature: typeof verifyCsrSignature
  verifyCertificateChain: typeof verifyCertificateChain
}

export const pki: PKI = {
  privateKeyFromPem,
  privateKeyToPem,
  privateKeyInfoToPem,
  inspectPublicKeyPem,
  inspectCertificate,
  createSelfSignedCertificate,
  issueCertificate,
  createCsr,
  verifyCertificateSignature,
  verifyCsrSignature,
  verifyCertificateChain,
}

export default pki
