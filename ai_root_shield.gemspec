# frozen_string_literal: true

require_relative "lib/ai_root_shield/version"

Gem::Specification.new do |spec|
  spec.name = "ai_root_shield"
  spec.version = AiRootShield::VERSION
  spec.authors = ["Ahmet KAHRAMAN"]
  spec.email = ["ahmetxhero@gmail.com"]

  spec.summary = "AI-powered mobile security library with advanced network security and enterprise policy management"
  spec.description = "An AI-powered Ruby library that performs comprehensive on-device compromise detection for mobile applications. Features include root/jailbreak detection, emulator detection, hooking framework detection, application integrity checks, advanced network security analysis with certificate pinning and proxy detection, enterprise policy management, AI behavioral analysis, and RASP protection - all without requiring a backend."
  spec.homepage = "https://github.com/ahmetxhero/ai-root-shield"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 2.7.0"

  spec.metadata["allowed_push_host"] = "https://rubygems.org"
  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = "https://github.com/ahmetxhero/ai-root-shield"
  spec.metadata["changelog_uri"] = "https://github.com/ahmetxhero/ai-root-shield/blob/main/CHANGELOG.md"

  # Specify which files should be added to the gem when it is released.
  spec.files = Dir.chdir(__dir__) do
    `git ls-files -z 2>/dev/null`.split("\x0").reject do |f|
      (f == __FILE__) || f.match(%r{\A(?:(?:bin|test|spec|features)/|\.(?:git|travis|circleci)|appveyor)})
    end
  end
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib"]

  # Runtime dependencies
  spec.add_dependency "json", "~> 2.6"
  spec.add_dependency "digest", "~> 3.1"
  spec.add_dependency "openssl", "~> 3.0"
  spec.add_dependency "onnxruntime", "~> 0.7"
  spec.add_dependency "numo-narray", "~> 0.9"

  # Development dependencies
  spec.add_development_dependency "bundler", "~> 2.0"
  spec.add_development_dependency "rake", "~> 13.0"
  spec.add_development_dependency "rspec", "~> 3.0"
  spec.add_development_dependency "rubocop", "~> 1.21"
  spec.add_development_dependency "yard", "~> 0.9"
end
