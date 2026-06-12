# frozen_string_literal: true

require_relative "lib/omniauth/bankid_cz/version"

Gem::Specification.new do |spec|
  spec.name = "omniauth-bankid_cz"
  spec.version = OmniAuth::BankidCz::VERSION
  spec.authors = ["Kamil Kukura", "OpenAI Codex"]
  spec.email = ["kamil.kukura@pentatri.cz"]

  spec.summary = "OmniAuth strategy for Czech BankID"
  spec.description = "This is strategy for OmniAuth library providing an authentication using Czech BankID (https://bankid.cz)"
  spec.homepage = "https://github.com/wbtcb/omniauth-bankid_cz"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.4.0"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = spec.homepage
  spec.metadata["changelog_uri"] = "#{spec.homepage}/CHANGELOG.md"

  # Specify which files should be added to the gem when it is released.
  # The `git ls-files -z` loads the files in the RubyGem that have been added into git.
  gemspec = File.basename(__FILE__)
  spec.files = IO.popen(%w[git ls-files -z], chdir: __dir__, err: IO::NULL) do |ls|
    ls.readlines("\x0", chomp: true).reject do |f|
      (f == gemspec) ||
        f.start_with?(*%w[bin/ Gemfile .gitignore test/])
    end
  end
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib"]

  spec.add_dependency "omniauth", "~> 2.1"
  spec.add_dependency "jwt", "~> 2.8"

  # For more information and examples about making a new gem, check out our
  # guide at: https://bundler.io/guides/creating_gem.html
end
