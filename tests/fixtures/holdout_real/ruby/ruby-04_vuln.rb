# frozen_string_literal: true

# Shape RH-RB-04: unanchored/partial regex decides request classification,
# so crafted values keep dangerous actions in a "safe" class.
class ActionClassifier
  SAFE_RE = /read/i

  def initialize(header_value)
    @header_value = header_value.to_s
  end

  def safe_action?
    SAFE_RE.match?(@header_value)
  end
end
