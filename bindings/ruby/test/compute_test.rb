# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../lib/charon'

class ComputeTest < Minitest::Test
  VECTORS = File.expand_path('../../c/tests/vectors.txt', __dir__)

  def test_vectors
    lines = File.readlines(VECTORS, chomp: true).grep_v(/\A#/)
    assert_operator lines.size, :>, 100
    Charon::Engine.open { |engine| lines.each { |line| check(engine, line) } }
  end

  def test_refusals
    Charon::Engine.open do |engine|
      assert_equal :invalid_input, assert_raises(Charon::Error) { engine.digest(:shake128, '', size: 65) }.kind
      assert_equal :invalid_input, assert_raises(Charon::Error) { engine.checksum(:crc32, '', seed: -1) }.kind
      assert_equal :invalid_input, assert_raises(Charon::Error) { engine.mac(:sha_256, 'key', '') }.kind
    end
  end

  def check(engine, line)
    function, algorithm, der, number, *parts, wanted = line.split
    name = algorithm.downcase.delete_prefix('hpke_').to_sym
    parts.map! { |part| bytes(part) }
    start = -> { compute(engine, function, name, der == '1', Integer(number), parts).value }
    case wanted
    when '!' then assert_raises(Charon::Error, line, &start)
    when '?' then refute_empty start.call, line
    else assert_equal function == 'checksum' ? wanted.hex : bytes(wanted), start.call || ''.b, line
    end
  end

  def bytes(text)
    text == '-' ? ''.b : [text].pack('H*')
  end

  def compute(engine, function, name, der, number, parts)
    data, key, nonce, associated, info, signature = parts
    case function
    when 'encrypt', 'decrypt' then engine.public_send(function, name, key, nonce, data, associated: associated)
    when 'hash' then engine.digest(name, data, size: number)
    when 'mac' then engine.mac(name, key, data)
    when 'derive_key' then engine.derive_key(name, key, number, salt: nonce, info: info)
    when 'sign' then engine.sign(name, key, data, der: der)
    when 'verify' then engine.verify(name, key, data, signature, der: der)
    when 'exchange_key' then engine.exchange_key(name, key, data)
    when 'seal', 'unseal' then engine.public_send(function, name, key, data, info: info, associated: associated)
    when 'compress' then engine.compress(name, data, level: number)
    when 'decompress' then engine.decompress(name, data, most: number)
    when 'checksum' then engine.checksum(name, data, seed: number)
    end
  end
end
