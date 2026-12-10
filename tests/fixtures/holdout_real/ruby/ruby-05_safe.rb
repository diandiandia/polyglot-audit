# frozen_string_literal: true

# Safe counterpart: callback restricted to a strict identifier shape.
class CallbackResponder
  CALLBACK_RE = /\A[A-Za-z_$][A-Za-z0-9_$]{0,40}\z/.freeze

  def body_for(params, payload)
    callback = params["callback"].to_s
    return payload unless CALLBACK_RE.match?(callback)

    "#{callback}(#{payload})"
  end
end
