# frozen_string_literal: true

# Shape RH-RB-05: arbitrary callback parameter reflected into a JS response body.
class CallbackResponder
  def body_for(params, payload)
    callback = params["callback"]
    "#{callback}(#{payload})"
  end
end
