# frozen_string_literal: true

# Shape RH-RB-02: URL parameter value written straight into a response header
# (CR/LF not rejected -> header injection).
class EchoHeaderResponder
  def apply(headers, params)
    label = params["label"]
    headers["X-Result-Label"] = label unless label.nil?
    headers
  end
end
