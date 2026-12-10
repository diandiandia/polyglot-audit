# frozen_string_literal: true

# Safe counterpart: reject control characters before writing the header.
class EchoHeaderResponder
  LABEL_RE = /\A[A-Za-z0-9 _.-]{0,64}\z/.freeze

  def apply(headers, params)
    label = params["label"].to_s
    headers["X-Result-Label"] = label if LABEL_RE.match?(label)
    headers
  end
end
