# frozen_string_literal: true

# Safe counterpart: full-string anchored match on a closed action set.
class ActionClassifier
  ACTIONS = %w[read list].freeze

  def initialize(header_value)
    @header_value = header_value.to_s
  end

  def safe_action?
    ACTIONS.include?(@header_value)
  end
end
