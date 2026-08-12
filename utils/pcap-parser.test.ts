import { PcapParser } from './pcap-parser';
import { FormatUtils } from './format-utils';
import fs from 'node:fs';
import path from 'node:path';

describe('PcapParser', () => {
  test('should throw error for invalid PCAP header', () => {
    const invalidBuffer = new ArrayBuffer(10);
    expect(() => PcapParser.parsePcapFile(invalidBuffer)).toThrow('PCAP文件无效：文件头过小');
  });

  test('should throw error for invalid magic number', () => {
    // 24字节头部，magic number填错
    const buf = new Uint8Array(24);
    buf[0] = 0x12; buf[1] = 0x34; buf[2] = 0x56; buf[3] = 0x78;
    expect(() => PcapParser.parsePcapFile(buf.buffer)).toThrow(/magic number/);
  });

  test('should accept valid BE/LE/NS magic numbers', () => {
    // 支持的magic number
    const magics = [0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1];
    for (const magic of magics) {
      const buf = new Uint8Array(24);
      new DataView(buf.buffer).setUint32(0, magic, false);
      expect(() => PcapParser.parsePcapFile(buf.buffer)).not.toThrow();
    }
  });

  test('should parse empty pcap (no packets)', () => {
    const buf = new Uint8Array(24);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets).toEqual([]);
    expect(result.summary.totalPackets).toBe(0);
    expect(result.summary.totalBytes).toBe(0);
    expect(result.fullHex).toBe(FormatUtils.arrayToHexString(buf));
  });


  test('should parse big-endian classic pcap record headers', () => {
    // magic A1B2C3D4 → big-endian file; record headers must use same endian
    const frameLen = 14;
    const buf = new Uint8Array(24 + 16 + frameLen);
    const dv = new DataView(buf.buffer);
    dv.setUint32(0, 0xa1b2c3d4, false); // BE magic on disk
    dv.setUint16(4, 2, false);
    dv.setUint16(6, 4, false);
    dv.setUint32(16, 0xffff, false);
    dv.setUint32(20, 1, false); // LINKTYPE_ETHERNET
    dv.setUint32(24, 1, false); // ts
    dv.setUint32(28, 2, false); // us
    dv.setUint32(32, frameLen, false); // caplen
    dv.setUint32(36, frameLen, false); // wirelen
    buf[40 + 12] = 0x08;
    buf[40 + 13] = 0x06; // ARP

    const full = PcapParser.parsePcapFile(buf.buffer);
    expect(full.packets.length).toBe(1);
    expect(full.packets[0].protocol).toBe('ARP');
    expect(full.packets[0].length).toBe(frameLen);

    const physical = PcapParser.parsePhysicalLayer(buf.buffer);
    expect(physical.packets.length).toBe(1);
    const records = (
      physical as typeof physical & {
        _physicalRecords?: Array<{ capturedLength: number; wireLength: number }>
      }
    )._physicalRecords ?? [];
    expect(records[0]?.wireLength).toBe(frameLen);
    expect(physical.packets[0].faults ?? []).toEqual([]);
  });

  test('should parse real big-endian proto_stack sample without RECORD_TRUNCATED', () => {
    const filePath = path.join(__dirname, '../test-samples/proto_stack_1784709948.pcap');
    if (!fs.existsSync(filePath)) return;
    const buf = fs.readFileSync(filePath);
    const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    const physical = PcapParser.parsePhysicalLayer(ab);
    expect(physical.packets.length).toBe(1);
    expect(physical.packets[0].length).toBe(93);
    const faults = physical.packets[0].faults ?? [];
    expect(faults.some(f => f.code === 'RECORD_TRUNCATED')).toBe(false);
    const records = (
      physical as typeof physical & {
        _physicalRecords?: Array<{ wireLength: number }>
      }
    )._physicalRecords ?? [];
    expect(records[0]?.wireLength).toBe(93);
  });

  test('should parse one minimal ARP packet', () => {
    // 构造：头部+1包（ARP）
    const buf = new Uint8Array(24 + 16 + 14);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true); // magic
    // packet header
    const offset = 24;
    new DataView(buf.buffer).setUint32(offset, 1, true); // ts
    new DataView(buf.buffer).setUint32(offset+4, 2, true); // us
    new DataView(buf.buffer).setUint32(offset+8, 14, true); // caplen
    // 以太网帧 ARP
    buf[24+16+12] = 0x08; buf[24+16+13] = 0x06; // EtherType=0x0806
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].protocol).toBe('ARP');
    expect(result.summary.protocols.ARP).toBe(1);
  });

  test('should parse VLAN-tagged IPv4 TCP packet', () => {
    // 14 eth + 4 vlan + 20 ip + 20 tcp = 58
    const buf = new Uint8Array(24 + 16 + 58);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 58, true);
    const ethOff = 40;
    buf[ethOff + 12] = 0x81; buf[ethOff + 13] = 0x00; // 802.1Q
    buf[ethOff + 14] = 0x00; buf[ethOff + 15] = 0x0a; // VLAN ID=10
    buf[ethOff + 16] = 0x08; buf[ethOff + 17] = 0x00; // inner IPv4
    const ipOff = ethOff + 18;
    buf[ipOff] = 0x45;
    buf[ipOff + 9] = 6; // TCP
    const tcpOff = ipOff + 20;
    buf[tcpOff] = 0x00; buf[tcpOff + 1] = 0x50; // src port 80
    buf[tcpOff + 13] = 0x02; // SYN
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].protocol).toBe('TCP');
    expect(result.packets[0].port).toBe(80);
    expect(result.packets[0].vlanIds).toEqual([10]);
    expect(result.packets[0].flags).toContain('SYN');
  });

  test('should parse double-tagged (Q-in-Q) IPv4 UDP packet', () => {
    // 14 + 4 + 4 + 20 + 8 = 50
    const buf = new Uint8Array(24 + 16 + 50);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 50, true);
    const ethOff = 40;
    buf[ethOff + 12] = 0x88; buf[ethOff + 13] = 0xa8; // 802.1ad
    buf[ethOff + 14] = 0x00; buf[ethOff + 15] = 0x64; // outer VLAN 100
    buf[ethOff + 16] = 0x81; buf[ethOff + 17] = 0x00; // inner 802.1Q
    buf[ethOff + 18] = 0x00; buf[ethOff + 19] = 0x0a; // inner VLAN 10
    buf[ethOff + 20] = 0x08; buf[ethOff + 21] = 0x00;
    const ipOff = ethOff + 22;
    buf[ipOff] = 0x45;
    buf[ipOff + 9] = 17;
    const udpOff = ipOff + 20;
    buf[udpOff] = 0x13; buf[udpOff + 1] = 0x88; // port 5000
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].protocol).toBe('UDP');
    expect(result.packets[0].port).toBe(5000);
    expect(result.packets[0].vlanIds).toEqual([100, 10]);
  });

  test('should parse one minimal IPv4 TCP packet with flags', () => {
    // 构造：头部+1包（IPv4+TCP）
    const buf = new Uint8Array(24 + 16 + 14 + 20 + 20);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 54, true); // 14+20+20
    // 以太网帧 EtherType=0x0800
    buf[40+12] = 0x08; buf[40+13] = 0x00;
    // IPv4 header
    buf[54] = 0x45; // version+ihl
    buf[63] = 6; // protocol=TCP
    // TCP header
    buf[74] = 0x00; buf[75] = 0x50; // src port 80
    buf[76] = 0x01; buf[77] = 0xbb; // dst port 443
    buf[87] = 0x12; // flags: SYN+ACK
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].protocol).toBe('TCP');
    expect(result.packets[0].flags).toContain('SYN');
    expect(result.packets[0].flags).toContain('ACK');
    expect(result.packets[0].port).toBe(80);
    expect(result.summary.protocols.TCP).toBe(1);
  });

  test('should parse one minimal IPv4 UDP packet', () => {
    const buf = new Uint8Array(24 + 16 + 14 + 20 + 8);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 42, true); // 14+20+8
    buf[40+12] = 0x08; buf[40+13] = 0x00;
    buf[54] = 0x45;
    buf[63] = 17; // protocol=UDP
    buf[74] = 0x13; buf[75] = 0x88; // src port 5000
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].protocol).toBe('UDP');
    expect(result.packets[0].port).toBe(5000);
    expect(result.summary.protocols.UDP).toBe(1);
  });

  test('should parse one minimal IPv4 ICMP packet', () => {
    const buf = new Uint8Array(24 + 16 + 14 + 20 + 8);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 42, true);
    buf[40+12] = 0x08; buf[40+13] = 0x00;
    buf[54] = 0x45;
    buf[63] = 1; // protocol=ICMP
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].protocol).toBe('ICMP');
    expect(result.summary.protocols.ICMP).toBe(1);
  });

  test('should parse one minimal IPv4 SMTP packet (TCP dst port 25)', () => {
    const buf = new Uint8Array(24 + 16 + 14 + 20 + 20);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 54, true);
    buf[40+12] = 0x08; buf[40+13] = 0x00;
    buf[54] = 0x45;
    buf[63] = 6; // protocol=TCP
    buf[74] = 0x00; buf[75] = 0x19; // src port 25
    buf[76] = 0x00; buf[77] = 0x19; // dst port 25
    buf[87] = 0x10; // flags: ACK
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].protocol).toBe('SMTP');
    expect(result.packets[0].port).toBe(25);
    expect(result.packets[0].flags).toContain('ACK');
    expect(result.summary.protocols.SMTP).toBe(1);
  });

  test('should parse one minimal IPv6 packet with addresses', () => {
    const buf = new Uint8Array(24 + 16 + 14 + 40);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 54, true);
    buf[40+12] = 0x86; buf[40+13] = 0xdd; // EtherType=0x86DD
    const ipOff = 40 + 14;
    buf[ipOff] = 0x60; // version=6
    buf[ipOff + 7] = 64; // hop limit
    buf[ipOff + 6] = 59; // no next header
    buf.set([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], ipOff + 8);
    buf.set([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], ipOff + 24);
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].protocol).toBe('IPv6(59)');
    expect(result.packets[0].source).toBe('2001:db8::1');
    expect(result.packets[0].destination).toBe('2001:db8::2');
    expect(result.packets[0].ipTtl).toBe(64);
    expect(result.summary.protocols['IPv6(59)']).toBe(1);
  });

  test('should parse one minimal IPv6 TCP packet with flags', () => {
    const buf = new Uint8Array(24 + 16 + 14 + 40 + 20);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 74, true); // 14+40+20
    buf[40+12] = 0x86; buf[40+13] = 0xdd;
    const ipOff = 54;
    buf[ipOff] = 0x60;
    buf[ipOff + 6] = 6; // next header=TCP
    buf[ipOff + 7] = 64;
    const tcpOff = ipOff + 40;
    buf[tcpOff] = 0x00; buf[tcpOff + 1] = 0x50; // src port 80
    buf[tcpOff + 2] = 0x01; buf[tcpOff + 3] = 0xbb; // dst port 443
    buf[tcpOff + 13] = 0x12; // SYN+ACK
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].protocol).toBe('TCP');
    expect(result.packets[0].port).toBe(80);
    expect(result.packets[0].flags).toContain('SYN');
    expect(result.packets[0].flags).toContain('ACK');
    expect(result.summary.protocols.TCP).toBe(1);
  });

  test('should parse one minimal IPv6 UDP packet', () => {
    const buf = new Uint8Array(24 + 16 + 14 + 40 + 8);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 62, true); // 14+40+8
    buf[40+12] = 0x86; buf[40+13] = 0xdd;
    const ipOff = 54;
    buf[ipOff] = 0x60;
    buf[ipOff + 6] = 17; // next header=UDP
    const udpOff = ipOff + 40;
    buf[udpOff] = 0x13; buf[udpOff + 1] = 0x88; // src port 5000
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].protocol).toBe('UDP');
    expect(result.packets[0].port).toBe(5000);
    expect(result.summary.protocols.UDP).toBe(1);
  });

  test('should parse IPv6 TCP through destination options extension header', () => {
    // 40B fixed + 8B dest options + 20B TCP
    const buf = new Uint8Array(24 + 16 + 14 + 40 + 8 + 20);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 82, true);
    buf[40+12] = 0x86; buf[40+13] = 0xdd;
    const ipOff = 54;
    buf[ipOff] = 0x60;
    buf[ipOff + 6] = 60; // destination options
    const extOff = ipOff + 40;
    buf[extOff] = 6; // next=TCP
    buf[extOff + 1] = 0; // ext len=0 → 8 bytes total
    const tcpOff = extOff + 8;
    buf[tcpOff] = 0x00; buf[tcpOff + 1] = 0x50;
    buf[tcpOff + 13] = 0x02; // SYN
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets[0].protocol).toBe('TCP');
    expect(result.packets[0].port).toBe(80);
    expect(result.packets[0].flags).toContain('SYN');
  });

  test('should handle malformed/short packets gracefully', () => {
    // caplen超大
    const buf = new Uint8Array(24 + 16);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 999999, true);
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(0);
  });

  test('should parse multiple packets and summary correctly', () => {
    // 两个包：一个ARP一个UDP
    const buf = new Uint8Array(24 + 2*(16+14+20+8));
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    // ARP
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 14, true);
    buf[40+12] = 0x08; buf[40+13] = 0x06;
    // UDP
    const off2 = 24+16+14;
    new DataView(buf.buffer).setUint32(off2, 3, true);
    new DataView(buf.buffer).setUint32(off2+4, 4, true);
    new DataView(buf.buffer).setUint32(off2+8, 42, true);
    buf[off2+16+12] = 0x08; buf[off2+16+13] = 0x00;
    buf[off2+16+14] = 0x45; // version+ihl
    buf[off2+16+14+9] = 17; // protocol=UDP
    buf[off2+16+14+20] = 0x13; buf[off2+16+14+21] = 0x88;
    const result = PcapParser.parsePcapFile(buf.buffer);
    expect(result.packets.length).toBe(2);
    expect(result.summary.totalPackets).toBe(2);
    expect(result.summary.protocols.ARP).toBe(1);
    expect(result.summary.protocols.UDP).toBe(1);
    expect(result.summary.totalBytes).toBe(result.packets[0].length + result.packets[1].length);
    expect(result.summary.topSources.length).toBeGreaterThan(0);
    expect(result.summary.topDestinations.length).toBeGreaterThan(0);
  });

  test('should parse TCP flags robustly', () => {
    // flags=0x3F（所有6位都置1）
    expect(PcapParser['parseTcpFlags'](0x3F)).toEqual(['FIN','SYN','RST','PSH','ACK','URG']);
    // flags=0x00
    expect(PcapParser['parseTcpFlags'](0x00)).toEqual([]);
    // 非法flags
    expect(PcapParser['parseTcpFlags'](null as unknown as number)).toEqual([]);
    expect(PcapParser['parseTcpFlags'](999999)).toEqual([]);
  });

  test('should parse and expose low-level fields (MAC, EtherType, IP, TCP, UDP)', () => {
    // 构造一个包含以太网、IP、TCP头的最小包
    const buf = new Uint8Array(24 + 16 + 14 + 20 + 20);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 54, true); // 14+20+20
    // 以太网头
    buf.set([0xaa,0xbb,0xcc,0xdd,0xee,0xff], 40); // dstMac
    buf.set([0x11,0x22,0x33,0x44,0x55,0x66], 46); // srcMac
    buf[52] = 0x08; buf[53] = 0x00; // EtherType=0x0800
    // IP头
    buf[54] = 0x45; // version+ihl
    buf[55] = 0x00; // TOS
    buf[56] = 0x00; buf[57] = 0x28; // total length
    buf[58] = 0x12; buf[59] = 0x34; // ID
    buf[60] = 0x00; buf[61] = 0x00; // flags+frag offset
    buf[62] = 0x40; // TTL=64
    buf[63] = 6; // protocol=TCP
    buf[64] = 0xde; buf[65] = 0xad; // header checksum
    buf[66] = 192; buf[67] = 168; buf[68] = 1; buf[69] = 1; // src IP
    buf[70] = 192; buf[71] = 168; buf[72] = 1; buf[73] = 2; // dst IP
    // TCP头
    buf[74] = 0x00; buf[75] = 0x50; // src port 80
    buf[76] = 0x01; buf[77] = 0xbb; // dst port 443
    buf[78] = 0x12; buf[79] = 0x34; buf[80] = 0x56; buf[81] = 0x78; // seq
    buf[82] = 0x9a; buf[83] = 0xbc; buf[84] = 0xde; buf[85] = 0xf0; // ack
    buf[86] = 0x50; // data offset+flags
    buf[87] = 0x18; // flags
    buf[88] = 0x01; buf[89] = 0x00; // win
    buf[90] = 0xbe; buf[91] = 0xef; // checksum
    buf[92] = 0x00; buf[93] = 0x00; // urg ptr
    const result = PcapParser.parsePcapFile(buf.buffer);
    const pkt = result.packets[0];
    expect(pkt.srcMac).toBe('11:22:33:44:55:66'.toUpperCase());
    expect(pkt.dstMac).toBe('AA:BB:CC:DD:EE:FF');
    expect(pkt.etherType).toBe('0x0800');
    expect(pkt.ipTtl).toBe(64);
    expect(pkt.ipId).toBe(0x1234);
    expect(pkt.ipChecksum).toBe('0xdead');
    expect(pkt.tcpSeq).toBe(0x12345678);
    expect(pkt.tcpAck).toBe(0x9abcdef0);
    expect(pkt.tcpWin).toBe(256);
    expect(pkt.tcpChecksum).toBe('0xbeef');
  });

  test('should parse and expose UDP low-level fields', () => {
    // 构造一个包含以太网、IP、UDP头的最小包
    const buf = new Uint8Array(24 + 16 + 14 + 20 + 8);
    new DataView(buf.buffer).setUint32(0, 0xa1b2c3d4, true);
    new DataView(buf.buffer).setUint32(24, 1, true);
    new DataView(buf.buffer).setUint32(28, 2, true);
    new DataView(buf.buffer).setUint32(32, 42, true); // 14+20+8
    // 以太网头
    buf.set([0xaa,0xbb,0xcc,0xdd,0xee,0xff], 40); // dstMac
    buf.set([0x11,0x22,0x33,0x44,0x55,0x66], 46); // srcMac
    buf[52] = 0x08; buf[53] = 0x00; // EtherType=0x0800
    // IP头
    buf[54] = 0x45; // version+ihl
    buf[63] = 17; // protocol=UDP
    // UDP头
    buf[74] = 0x13; buf[75] = 0x88; // src port 5000
    buf[76] = 0x27; buf[77] = 0x10; // dst port 10000
    buf[78] = 0x00; buf[79] = 0x08; // len=8
    buf[80] = 0xbe; buf[81] = 0xef; // checksum
    const result = PcapParser.parsePcapFile(buf.buffer);
    const pkt = result.packets[0];
    expect(pkt.srcMac).toBe('11:22:33:44:55:66'.toUpperCase());
    expect(pkt.dstMac).toBe('AA:BB:CC:DD:EE:FF');
    expect(pkt.etherType).toBe('0x0800');
    expect(pkt.udpLen).toBe(8);
    expect(pkt.udpChecksum).toBe('0xbeef');
  });

  test('should parse real sniffer-classic.pcap sample file', () => {
    const filePath = path.join(__dirname, '../test/fixtures/sniffer-classic.pcap');
    if (!fs.existsSync(filePath)) return;
    const buf = fs.readFileSync(filePath);
    const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    const result = PcapParser.parsePcapFile(ab);
    expect(result.summary.totalPackets).toBeGreaterThan(0);
    expect(result.packets.length).toBe(result.summary.totalPackets);
  });

  test('should parse real sniffer.pcap (PCAPNG) sample file', () => {
    const filePath = path.join(__dirname, '../test/fixtures/sniffer.pcap');
    if (!fs.existsSync(filePath)) return;
    const buf = fs.readFileSync(filePath);
    const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    const result = PcapParser.parsePcapFile(ab);
    expect(result.summary.totalPackets).toBe(76);
    expect(result.packets.length).toBe(76);
    expect(result.packets[0].protocol).toBeDefined();
  });
}); 