export interface Asn1Validator {
  name: string
  tagClass: number
  type: number
  constructed: boolean
  value: Asn1Validator[]
  capture?: string
  captureAsn1?: string
  captureBitStringContents?: string
  captureBitStringValue?: string
  optional?: boolean
  composed?: boolean
}

export interface ValidatorMap {
  asn1PrivateKeyValidator: Asn1Validator
  asn1PublicKeyValidator: Asn1Validator
  /** @deprecated Use `asn1PrivateKeyValidator` instead. */
  ans1PrivateKeyValidator: Asn1Validator
  /** @deprecated Use `asn1PublicKeyValidator` instead. */
  ans1PublicKeyValidator: Asn1Validator
}
