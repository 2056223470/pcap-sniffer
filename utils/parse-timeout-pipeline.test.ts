import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { loadRawPcapData } from './pcap-loader'
import { createPipelineFromRaw, runLayerParseUpToAsync } from './layer-pipeline'
import { ParseTimeoutError } from './parse-deadline'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'

describe('layer pipeline parse timeout', () => {
  test('runLayerParseUpToAsync aborts when parseTimeoutMs is very small', async () => {
    const pcapPath = resolve(__dirname, '../test-samples/Lab1/TCP.pcap')
    const buf = readFileSync(pcapPath).buffer.slice(0)
    const raw = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, raw, {
      ...DEFAULT_PARSE_OPTIONS,
      parseTimeoutMs: 1
    })

    await expect(runLayerParseUpToAsync(pipeline, 'physical')).rejects.toBeInstanceOf(
      ParseTimeoutError
    )
    expect(pipeline.layerStatus.physical).toBe('error')
  })
})
