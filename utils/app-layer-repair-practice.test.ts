import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  attachAppLayerRepairFromPcap,
  gradeAppLayerRepairResults,
  referenceAppLayerRepair,
  resolveAppLayerRepairItems,
  type AppLayerRepairCase
} from './app-layer-repair-practice'
import { testSamplePath } from './sample-paths.node'

describe('app-layer-repair-practice reference', () => {
  test('TAB 分隔请求行 → HTTP GET（模糊置信度）', () => {
    const out = referenceAppLayerRepair('GET\t/lab4/not-found.html\tHTTP/1.1')
    expect(out.proto_type).toBe('HTTP')
    expect(out.cmd_type).toBe('GET')
    expect(out.code).toBe(0)
    expect(out.confidence).toBe(0.8)
    expect(out.clean_text).toContain('GET /LAB4/NOT-FOUND.HTML')
  })

  test('行首 NUL 重组垃圾 → SMTP EHLO', () => {
    const out = referenceAppLayerRepair('\x00\x00EHLO client.lab4.local')
    expect(out.proto_type).toBe('SMTP')
    expect(out.cmd_type).toBe('EHLO')
    expect(out.confidence).toBe(0.75)
    expect(out.clean_text).toBe('EHLO CLIENT.LAB4.LOCAL')
  })

  test('MAIL FROM 冒号后空格 → 归一地址命令', () => {
    const out = referenceAppLayerRepair('MAIL FROM: <student@lab4.local>')
    expect(out.proto_type).toBe('SMTP')
    expect(out.cmd_type).toBe('MAIL')
    expect(out.clean_text).toBe('MAIL FROM:<STUDENT@LAB4.LOCAL>')
    expect(out.confidence).toBe(0.75)
  })

  test('SMTP 354 response classified as 3xx with code', () => {
    const out = referenceAppLayerRepair('354 End data with <CRLF>.<CRLF>')
    expect(out.proto_type).toBe('SMTP')
    expect(out.cmd_type).toBe('UNKNOWN')
    expect(out.code).toBe(354)
    expect(out.confidence).toBe(1.0)
  })

  test('gibberish → UNKNOWN confidence 0', () => {
    const out = referenceAppLayerRepair('@@@ not-a-protocol xyz 123 !!!')
    expect(out.proto_type).toBe('UNKNOWN')
    expect(out.confidence).toBe(0)
  })

  test('gradeAppLayerRepairResults accepts reference outputs', () => {
    const cases: AppLayerRepairCase[] = [
      {
        id: 'a',
        label: 'a',
        category: 'http',
        raw_line: 'GET /x HTTP/1.1',
        expected: referenceAppLayerRepair('GET /x HTTP/1.1')
      },
      {
        id: 'b',
        label: 'b',
        category: 'noise',
        raw_line: '@@@',
        expected: referenceAppLayerRepair('@@@')
      }
    ]
    const actual = cases.map(c => referenceAppLayerRepair(c.raw_line))
    const grade = gradeAppLayerRepairResults(cases, actual)
    expect(grade.passed).toBe(2)
    expect(grade.total).toBe(2)
  })

  test('attachAppLayerRepairFromPcap works when pcapData.packets is still empty', () => {
    const pcapPath = resolve(testSamplePath(resolve(__dirname, '..'), 4, 'app_layer_repair', 'app_layer_repair.pcap'))
    const buf = readFileSync(pcapPath)
    const rawBuffer = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    const session = {
      fileName: 'app_layer_repair.pcap',
      rawBuffer,
      pcapData: { packets: [] as Array<{ data: string }> },
      pipeline: { packets: [] as Array<{ data: string }> },
      appLayerRepairItems: null as null
    }
    expect(attachAppLayerRepairFromPcap(session)).toBe(true)
    expect(session.appLayerRepairItems).toHaveLength(20)
    session.appLayerRepairItems = null
    expect(resolveAppLayerRepairItems(session)).toHaveLength(20)
  })
})
