import {
  BUILTIN_PPP_PRACTICE_VECTORS,
  buildHdlcWireFromCapture,
  judgePppFramingRun,
  pppFaultTolerantFramingReference
} from './ppp-framing-practice'

describe('ppp-framing-practice', () => {
  test('reference framing accepts valid control vector', () => {
    const valid = BUILTIN_PPP_PRACTICE_VECTORS.find(v => v.id === 'demo_valid')!
    const { frames, log } = pppFaultTolerantFramingReference(valid.wireBytes)
    const judged = judgePppFramingRun(frames, log, true)
    expect(judged.accepted).toBe(true)
    expect(frames.length).toBe(1)
    expect(frames[0].length).toBe(4)
  })

  test('reference framing rejects bad escape vector', () => {
    const bad = BUILTIN_PPP_PRACTICE_VECTORS.find(v => v.id === 'demo_bad_escape')!
    const { frames, log } = pppFaultTolerantFramingReference(bad.wireBytes)
    const judged = judgePppFramingRun(frames, log, false)
    expect(judged.accepted).toBe(false)
    expect(log).toContain('无效转义')
  })

  test('reference framing rejects short length vector', () => {
    const short = BUILTIN_PPP_PRACTICE_VECTORS.find(v => v.id === 'demo_length_short')!
    const { frames, log } = pppFaultTolerantFramingReference(short.wireBytes)
    const judged = judgePppFramingRun(frames, log, false)
    expect(judged.accepted).toBe(false)
    expect(log).toContain('长度异常')
  })

  test('buildHdlcWireFromCapture applies invalid_escape_pair defect', () => {
    const capture = new Uint8Array([0xff, 0x03, 0x00, 0x21, 0x41, 0x42, 0x43, 0x44])
    const wire = buildHdlcWireFromCapture(capture, 'invalid_escape_pair')
    const { log } = pppFaultTolerantFramingReference([...wire])
    expect(log).toContain('无效转义')
  })
})
