# frozen_string_literal: true

# Shape RH-RB-03: secret comparison uses ordinary string equality (timing).
class TokenVerifier
  def initialize(expected)
    @expected = expected
  end

  def valid?(provided)
    provided == @expected
  end
end
