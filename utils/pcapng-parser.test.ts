import { DLT_EN10MB, DLT_PPP, DLT_PPP_SERIAL } from './datalink-types'
import { PcapNgParser } from './pcapng-parser'
import { concatUint8Arrays, writeEpb, writeIdb, writeShb } from './pcapng-write'

function buildMultiIfacePcapng(): Uint8Array {
  const frame = Uint8Array.from([0x45, 0x00, 0x00, 0x14])
  const chunks = [
    writeShb(),
    writeIdb(DLT_EN10MB),
    writeIdb(DLT_PPP),
    writeIdb(DLT_PPP_SERIAL),
    writeEpb(0, 1, 0, frame),
    writeEpb(1, 2, 0, frame),
    writeEpb(2, 3, 0, Uint8Array.from([0x41, 0x42, 0x43, 0x7e]))
  ]
  return new Uint8Array(concatUint8Arrays(chunks))
}

describe('PcapNgParser', () => {
  test('IDB 固定字段 LinkType 按接口写入各包', () => {
    const buf = buildMultiIfacePcapng()
    const linkTypes: number[] = []
    PcapNgParser.parsePackets(buf, (_data, _ts, _us, linkType) => {
      linkTypes.push(linkType)
      return null
    })
    expect(linkTypes).toEqual([DLT_EN10MB, DLT_PPP, DLT_PPP_SERIAL])
  })
})
