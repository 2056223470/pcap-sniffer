import { validatePppSerialHdlc } from './hdlc-serial-validator'
import { buildHdlcWireFromCapture } from '../ppp-framing-practice'
import { DEFAULT_PARSE_OPTIONS } from '../../types/parse-options'

const opts = DEFAULT_PARSE_OPTIONS.validation

function pad64(wire: Uint8Array): Uint8Array {
  if (wire.length >= 64) return wire
  const out = new Uint8Array(64)
  out.set(wire)
  return out
}

describe('validatePppSerialHdlc', () => {
  const body = Uint8Array.from([0xff, 0x03, 0x00, 0x21, 0x45, 0x00, 0x00, 0x14])

  test('accepts normal framed wire', () => {
    const wire = pad64(buildHdlcWireFromCapture(body, 'none'))
    expect(validatePppSerialHdlc(wire, opts)).toEqual([])
  })

  test('reports missing start flag', () => {
    const wire = pad64(buildHdlcWireFromCapture(body, 'missing_start_flag'))
    const faults = validatePppSerialHdlc(wire, opts)
    expect(faults.map(f => f.code)).toEqual(['HDLC_FLAG_MISSING_START'])
  })

  test('reports bad end flag', () => {
    const wire = pad64(buildHdlcWireFromCapture(body, 'bad_end_flag'))
    const faults = validatePppSerialHdlc(wire, opts)
    expect(faults.map(f => f.code)).toEqual(['HDLC_FLAG_BAD_END'])
  })

  test('reports invalid escape', () => {
    const wire = pad64(buildHdlcWireFromCapture(body, 'invalid_escape_pair'))
    const faults = validatePppSerialHdlc(wire, opts)
    expect(faults.map(f => f.code)).toEqual(['HDLC_ESCAPE_INVALID'])
  })

  test('reports frame too short', () => {
    const wire = pad64(buildHdlcWireFromCapture(body, 'frame_too_short'))
    const faults = validatePppSerialHdlc(wire, opts)
    expect(faults.map(f => f.code)).toEqual(['HDLC_FRAME_LENGTH_INVALID'])
  })
})
