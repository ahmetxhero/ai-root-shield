# frozen_string_literal: true

require "bundler/gem_tasks"
require "rspec/core/rake_task"
require "rubocop/rake_task"

RSpec::Core::RakeTask.new(:spec)
RuboCop::RakeTask.new

desc "Run all tests and linting"
task :test => [:spec, :rubocop]

desc "Generate documentation"
task :doc do
  sh "yard doc"
end

desc "Clean generated files"
task :clean do
  sh "rm -rf coverage/"
  sh "rm -rf doc/"
  sh "rm -rf pkg/"
end

desc "Run example scans"
task :examples do
  puts "Running example scans..."
  
  puts "\n=== Clean Device Scan ==="
  sh "ruby exe/ai_root_shield --format text examples/device_logs/clean_device.json"
  
  puts "\n=== Rooted Device Scan ==="
  sh "ruby exe/ai_root_shield --format text examples/device_logs/rooted_android.json"
end

task :default => :test
