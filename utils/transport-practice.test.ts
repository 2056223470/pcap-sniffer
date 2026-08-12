import {
  applyTcpReassemblyPracticeEffect,
  reassembleTcpReference,
  separateFlowsReference,
  type TcpReassemblyScenarioInput,
  type TransportFlowPacketInput
} from './transport-practice'

describe('transport-practice reference', () => {
  test('separateFlowsReference isolates invalid port and orphan checksum', () => {
    const packets: Array<TransportFlowPacketInput & { index: number }> = [
      {
        index: 1,
        packetIndex: 0,
        src_ip: '10.0.1.1',
        dst_ip: '10.0.1.2',
        src_port: 50001,
        dst_port: 8080,
        protocol: 'TCP',
        checksum_ok: true,
        seq: 1000,
        ts: 1
      },
      {
        index: 5,
        packetIndex: 4,
        src_ip: '10.0.1.1',
        dst_ip: '10.0.1.2',
        src_port: 0,
        dst_port: 8080,
        protocol: 'TCP',
        checksum_ok: true,
        seq: 1200,
        ts: 2
      },
      {
        index: 7,
        packetIndex: 6,
        src_ip: '10.0.1.1',
        dst_ip: '10.0.1.9',
        src_port: 50099,
        dst_port: 8099,
        protocol: 'TCP',
        checksum_ok: false,
        seq: 1400,
        ts: 3
      }
    ]
    const { suspectIndices1Based } = separateFlowsReference(packets)
    expect(suspectIndices1Based).toEqual(expect.arrayContaining([5, 7]))
  })

  test('reassembleTcpReference fills holes when not strict', () => {
    const ref = reassembleTcpReference(
      [
        { index: 1, seq: 3000, payload: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20], checksum_ok: true, ts: 1 },
        { index: 2, seq: 3070, payload: [21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40], checksum_ok: true, ts: 2 }
      ],
      false
    )
    expect(ref.dataLen).toBe(90)
    expect(ref.holes).toHaveLength(1)
  })

  test('applyTcpReassemblyPracticeEffect reorders disordered capture and marks holes', () => {
    const scenarios: TcpReassemblyScenarioInput[] = [
      {
        scenarioId: 'tcp_60101',
        strict: false,
        segments: [
          { index: 1, seq: 1000, payload: [1, 2, 3], checksum_ok: true, ts: 1 },
          { index: 2, seq: 1006, payload: [7, 8, 9], checksum_ok: true, ts: 2 },
          { index: 3, seq: 1003, payload: [4, 5, 6], checksum_ok: true, ts: 3 }
        ]
      },
      {
        scenarioId: 'tcp_60103',
        strict: false,
        segments: [
          { index: 6, seq: 3000, payload: [1, 2, 3, 4, 5], checksum_ok: true, ts: 1 },
          { index: 7, seq: 3010, payload: [6, 7, 8, 9, 10], checksum_ok: true, ts: 2 }
        ]
      }
    ]
    const effect = applyTcpReassemblyPracticeEffect(
      scenarios,
      [
        { scenarioId: 'tcp_60101', dataLen: 9, holes: [], suspect: [], base: 1000 },
        {
          scenarioId: 'tcp_60103',
          dataLen: 15,
          holes: [[5, 10]],
          suspect: [],
          base: 3000
        }
      ],
      9
    )
    expect(effect.treeDisplayOrder).not.toBeNull()
    // 乱序场景应按 Seq：包1 → 包3 → 包2
    expect(effect.treeDisplayOrder!.slice(0, 3)).toEqual([0, 2, 1])
    expect(effect.faultAttachments.some(f => f.fault.message.includes('空洞'))).toBe(true)
    // 乱序只重排、不挂 fault
    expect(effect.faultAttachments.some(f => f.fault.message.includes('乱序'))).toBe(false)
  })
})
