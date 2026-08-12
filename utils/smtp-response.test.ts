import {
  formatSmtpResponseLine,
  smtpResponseClass,
  smtpSevenStepHint
} from './smtp-response'

describe('smtp-response', () => {
  test('classifies 2xx/3xx/4xx/5xx', () => {
    expect(smtpResponseClass(250)).toBe('2xx')
    expect(smtpResponseClass(354)).toBe('3xx')
    expect(smtpResponseClass(450)).toBe('4xx')
    expect(smtpResponseClass(550)).toBe('5xx')
  })

  test('formats response with class label and scenario', () => {
    const line = formatSmtpResponseLine(354, 'End data with <CRLF>.<CRLF>')
    expect(line).toContain('3xx')
    expect(line).toContain('354')
  })

  test('seven-step hints for DATA phase nodes', () => {
    expect(smtpSevenStepHint('354 End data with <CRLF>.<CRLF>')).toContain('354')
    expect(smtpSevenStepHint('.')).toContain('结束标记')
    expect(smtpSevenStepHint('250 OK message queued')).toContain('入队')
  })
})
