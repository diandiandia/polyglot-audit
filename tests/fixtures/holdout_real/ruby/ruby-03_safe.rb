# frozen_string_literal: true

# Safe counterpart: fixed-length, early-exit-free comparison.
class TokenVerifier
  def initialize(expected)
    @expected = expected.to_s
  end

  def valid?(provided)
    a = provided.to_s.bytes
    b = @expected.bytes
    return false unless a.length == b.length

    delta = 0
    a.each_with_index { |byte, i| delta |= byte ^ b[i] }
    delta.zero?
  end
end
