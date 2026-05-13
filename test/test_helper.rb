# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "omniauth/bankid_cz"

require "base64"
require "digest"
require "json"
require "jwt"
require "minitest/autorun"
require "rack/mock"
require "rack/utils"

class Minitest::Test
  FakeResponse = Struct.new(:code, :body)

  private

  def with_env(env)
    previous = env.keys.to_h { |key| [key, ENV.fetch(key, nil)] }
    env.each { |key, value| value.nil? ? ENV.delete(key) : ENV[key] = value }
    yield
  ensure
    previous.each { |key, value| value.nil? ? ENV.delete(key) : ENV[key] = value }
  end
end
