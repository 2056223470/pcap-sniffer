import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import { buildAppReportDocument } from './app-report-builder'
import { exportAppReport } from './app-report-export'
import { getAppReportRenderer } from './app-report-renderers'

import { testSamplePath } from './sample-paths.node'

const SAMPLE = testSamplePath(resolve(__dirname, '..'), 1, 'comprehensive-coverage.pcapng')

describe('app-report export framework', () => {
  test('builds document and renders markdown/html', () => {
    if (!existsSync(SAMPLE)) {
      throw new Error('缺少 test-samples/Lab1/comprehensive-coverage.pcapng')
    }
    const raw = readFileSync(SAMPLE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const data = PcapParser.parsePcapFile(buf)

    const doc = buildAppReportDocument({
      fileName: 'comprehensive-coverage.pcapng',
      scope: 'all',
      format: 'markdown',
      packets: data.packets
    })

    expect(doc.meta.exportedPacketCount).toBe(31)
    expect(doc.summary.parsedCount).toBeGreaterThan(0)
    expect(doc.entries[0].constraints.length).toBeGreaterThan(0)
    expect(doc.entries[0].constraints[0].status).toBe('pending')

    const md = getAppReportRenderer('markdown').render(doc)
    expect(md).toContain('# 应用层解析实验报告')
    expect(md).toContain('约束验证（框架）')

    const html = getAppReportRenderer('html').render(doc)
    expect(html).toContain('<!DOCTYPE html>')
    expect(html).toContain('约束验证（框架）')

    const exported = exportAppReport({
      fileName: 'comprehensive-coverage.pcapng',
      scope: 'current',
      format: 'html',
      packets: data.packets,
      selectedPacketIndex: 0
    })
    expect(exported.filename).toBe('comprehensive-coverage-app-report.html')
    expect(exported.document.entries).toHaveLength(1)
  })
})
