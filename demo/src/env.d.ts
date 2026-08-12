/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_PCAP_API_BASE?: string
  readonly VITE_PCAP_CREATE_REPORT_URL?: string
  readonly VITE_PCAP_REPORT_FILE_UPLOAD_URL?: string
  readonly VITE_PCAP_SAVE_EXPERIMENT_RECORD_URL?: string
  readonly VITE_PCAP_API_TOKEN?: string
  readonly VITE_DATA_GENERATION_URL?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
