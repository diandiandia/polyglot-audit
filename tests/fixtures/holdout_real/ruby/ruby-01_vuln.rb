# frozen_string_literal: true

# Shape RH-RB-01: attacker-supplied header chooses an outbound/redirect URL target.
class ForwardingPolicy
  def target_for(headers)
    host = headers["X-Forward-Host"]
    return "https://#{host}/ingest" unless host.nil? || host.empty?

    "https://internal-ingest.example/ingest"
  end
end
