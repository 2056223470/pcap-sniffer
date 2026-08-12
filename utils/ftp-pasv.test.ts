import { computePasvDataPort, parsePasv227Line } from './ftp-pasv'

describe('ftp-pasv', () => {
  test('parses textbook 227 example and computes port 29997', () => {
    const pasv = parsePasv227Line('227 Entering Passive Mode (127,0,0,1,117,45)')
    expect(pasv).not.toBeNull()
    expect(pasv!.host).toBe('127.0.0.1')
    expect(pasv!.portHi).toBe(117)
    expect(pasv!.portLo).toBe(45)
    expect(pasv!.dataPort).toBe(29997)
    expect(computePasvDataPort(117, 45)).toBe(29997)
  })
})
