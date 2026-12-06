import type { Asn1Validator, ValidatorMap } from './types'
import { Class, Type } from './asn1'

export const asn1PrivateKeyValidator: Asn1Validator = {
  // PrivateKeyInfo
  name: 'PrivateKeyInfo',
  tagClass: Class.UNIVERSAL,
  type: Type.SEQUENCE,
  constructed: true,
  value: [{
    // Version (INTEGER)
    name: 'PrivateKeyInfo.version',
    tagClass: Class.UNIVERSAL,
    type: Type.INTEGER,
    constructed: false,
    capture: 'privateKeyVersion',
    value: [],
  }, {
    // privateKeyAlgorithm
    name: 'PrivateKeyInfo.privateKeyAlgorithm',
    tagClass: Class.UNIVERSAL,
    type: Type.SEQUENCE,
    constructed: true,
    value: [{
      name: 'AlgorithmIdentifier.algorithm',
      tagClass: Class.UNIVERSAL,
      type: Type.OID,
      constructed: false,
      capture: 'privateKeyOid',
      value: [],
    }],
  }, {
    // PrivateKey
    name: 'PrivateKeyInfo',
    tagClass: Class.UNIVERSAL,
    type: Type.OCTETSTRING,
    constructed: false,
    capture: 'privateKey',
    value: [],
  }],
}

export const asn1PublicKeyValidator: Asn1Validator = {
  name: 'SubjectPublicKeyInfo',
  tagClass: Class.UNIVERSAL,
  type: Type.SEQUENCE,
  constructed: true,
  captureAsn1: 'subjectPublicKeyInfo',
  value: [{
    name: 'SubjectPublicKeyInfo.AlgorithmIdentifier',
    tagClass: Class.UNIVERSAL,
    type: Type.SEQUENCE,
    constructed: true,
    value: [{
      name: 'AlgorithmIdentifier.algorithm',
      tagClass: Class.UNIVERSAL,
      type: Type.OID,
      constructed: false,
      capture: 'publicKeyOid',
      value: [],
    }],
  },
  // capture group for public key bit string
  {
    name: 'SubjectPublicKeyInfo.subjectPublicKey',
    tagClass: Class.UNIVERSAL,
    type: Type.BITSTRING,
    constructed: false,
    composed: true,
    captureBitStringValue: 'ed25519PublicKey',
    value: [],
  }],
}

/** @deprecated Use `asn1PrivateKeyValidator` instead. */
export const ans1PrivateKeyValidator: Asn1Validator = asn1PrivateKeyValidator

/** @deprecated Use `asn1PublicKeyValidator` instead. */
export const ans1PublicKeyValidator: Asn1Validator = asn1PublicKeyValidator

export const asn1Validator: ValidatorMap = {
  asn1PrivateKeyValidator,
  asn1PublicKeyValidator,
  ans1PrivateKeyValidator,
  ans1PublicKeyValidator,
}

export default asn1Validator
