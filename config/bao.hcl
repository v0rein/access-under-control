ui = false
api_addr = "https://bao:8200"
cluster_addr = "https://bao:8201"

storage "raft" {
  path = "/bao/data"
  node_id = "lab"
}

listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/identity/server.crt"
  tls_key_file = "/identity/server.key"
  tls_min_version = "tls12"
}

audit "file" "lab" {
  description = "Private local audit trail; export allowlisted summaries only."
  options {
    file_path = "/audit/audit.jsonl"
    mode = "0600"
  }
}
