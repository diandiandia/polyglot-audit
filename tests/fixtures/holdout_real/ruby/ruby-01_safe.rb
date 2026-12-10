# frozen_string_literal: true

# Safe counterpart: forward host must match a fixed allowlist.
class ForwardingPolicy
  ALLOWED_HOSTS = %w[ingest-a.internal ingest-b.internal].freeze

  def target_for(headers)
    host = headers["X-Forward-Host"].to_s
    return "https://internal-ingest.example/ingest" unless ALLOWED_HOSTS.include?(host)

    "https://#{host}/ingest"
  end
end
