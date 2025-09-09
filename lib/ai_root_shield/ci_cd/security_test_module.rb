# frozen_string_literal: true

require 'json'
require 'yaml'
require 'fileutils'

module AiRootShield
  module CiCd
    # CI/CD integration security testing module
    class SecurityTestModule
      # Supported CI/CD platforms
      SUPPORTED_PLATFORMS = %w[
        github_actions
        gitlab_ci
        jenkins
        azure_devops
        circleci
        travis_ci
        bitbucket_pipelines
      ].freeze
      
      # Test result statuses
      TEST_STATUSES = {
        passed: 'PASSED',
        failed: 'FAILED',
        warning: 'WARNING',
        skipped: 'SKIPPED',
        error: 'ERROR'
      }.freeze
      
      def initialize(config = {})
        @config = config
        @test_results = []
        @artifacts_path = config[:artifacts_path] || './security_test_artifacts'
        @report_format = config[:report_format] || 'json'
        @fail_on_high_risk = config[:fail_on_high_risk] || true
        @risk_threshold = config[:risk_threshold] || 70
      end
      
      # Run comprehensive security tests for CI/CD pipeline
      def run_security_tests(device_logs_path, options = {})
        setup_test_environment
        
        test_suite = {
          metadata: generate_test_metadata(options),
          test_results: [],
          summary: {},
          artifacts: []
        }
        
        begin
          # Load device logs
          device_logs = load_device_logs(device_logs_path)
          
          # Run platform-specific tests
          if device_logs['platform'] == 'android'
            test_suite[:test_results] << run_android_security_tests(device_logs)
          elsif device_logs['platform'] == 'ios'
            test_suite[:test_results] << run_ios_security_tests(device_logs)
          else
            test_suite[:test_results] << run_generic_security_tests(device_logs)
          end
          
          # Run cross-platform tests
          test_suite[:test_results] << run_cross_platform_tests(device_logs)
          
          # Generate test summary
          test_suite[:summary] = generate_test_summary(test_suite[:test_results])
          
          # Generate artifacts
          test_suite[:artifacts] = generate_test_artifacts(test_suite)
          
          # Determine pipeline result
          pipeline_result = determine_pipeline_result(test_suite[:summary])
          test_suite[:pipeline_result] = pipeline_result
          
          # Export results
          export_test_results(test_suite)
          
          test_suite
          
        rescue StandardError => e
          handle_test_error(e, test_suite)
        end
      end
      
      # Generate CI/CD configuration for specific platform
      def generate_ci_config(platform, options = {})
        case platform.to_s.downcase
        when 'github', 'github_actions'
          generate_github_actions_config(options)
        when 'gitlab', 'gitlab_ci'
          generate_gitlab_ci_config(options)
        when 'jenkins'
          generate_jenkins_config(options)
        when 'azure', 'azure_devops'
          generate_azure_devops_config(options)
        when 'circleci'
          generate_circleci_config(options)
        else
          raise "Unsupported CI/CD platform: #{platform}"
        end
      end
      
      private
      
      # Setup test environment
      def setup_test_environment
        FileUtils.mkdir_p(@artifacts_path) unless Dir.exist?(@artifacts_path)
        @test_start_time = Time.now
      end
      
      # Load and validate device logs
      def load_device_logs(device_logs_path)
        unless File.exist?(device_logs_path)
          raise "Device logs file not found: #{device_logs_path}"
        end
        
        content = File.read(device_logs_path)
        JSON.parse(content)
      rescue JSON::ParserError => e
        raise "Invalid JSON in device logs: #{e.message}"
      end
      
      # Run Android-specific security tests
      def run_android_security_tests(device_logs)
        android_module = AiRootShield::Platform::AndroidSecurityModule.new
        results = android_module.analyze_device_security(device_logs)
        
        {
          test_name: 'Android Security Analysis',
          platform: 'android',
          status: determine_test_status(results[:risk_score]),
          risk_score: results[:risk_score],
          risk_factors: results[:risk_factors],
          details: {
            safetynet: format_safetynet_test_results(results[:safetynet]),
            play_integrity: format_play_integrity_test_results(results[:play_integrity]),
            hardware_security: format_hardware_test_results(results[:hardware_security]),
            system_integrity: format_system_integrity_test_results(results[:system_integrity])
          },
          recommendations: generate_android_test_recommendations(results),
          execution_time: calculate_execution_time
        }
      end
      
      # Run iOS-specific security tests
      def run_ios_security_tests(device_logs)
        ios_module = AiRootShield::Platform::IosSecurityModule.new
        results = ios_module.analyze_device_security(device_logs)
        
        {
          test_name: 'iOS Security Analysis',
          platform: 'ios',
          status: determine_test_status(results[:risk_score]),
          risk_score: results[:risk_score],
          risk_factors: results[:risk_factors],
          details: {
            jailbreak_detection: format_jailbreak_test_results(results[:jailbreak_detection]),
            code_signing: format_code_signing_test_results(results[:code_signing]),
            sandbox_integrity: format_sandbox_test_results(results[:sandbox_integrity]),
            dyld_injection: format_dyld_test_results(results[:dyld_injection]),
            hardware_security: format_hardware_test_results(results[:hardware_security]),
            system_integrity: format_system_integrity_test_results(results[:system_integrity])
          },
          recommendations: generate_ios_test_recommendations(results),
          execution_time: calculate_execution_time
        }
      end
      
      # Run generic security tests
      def run_generic_security_tests(device_logs)
        # Basic security analysis for unknown platforms
        risk_factors = []
        risk_score = 0
        
        # Check for basic compromise indicators
        if device_logs.dig('root_indicators')&.any?
          risk_factors << 'ROOT_INDICATORS_DETECTED'
          risk_score += 30
        end
        
        if device_logs.dig('debug_enabled')
          risk_factors << 'DEBUG_MODE_ENABLED'
          risk_score += 15
        end
        
        {
          test_name: 'Generic Security Analysis',
          platform: 'generic',
          status: determine_test_status(risk_score),
          risk_score: risk_score,
          risk_factors: risk_factors,
          details: {
            basic_checks: {
              root_indicators: device_logs.dig('root_indicators') || [],
              debug_enabled: device_logs.dig('debug_enabled') || false,
              developer_options: device_logs.dig('developer_options') || false
            }
          },
          recommendations: generate_generic_test_recommendations(risk_factors),
          execution_time: calculate_execution_time
        }
      end
      
      # Run cross-platform security tests
      def run_cross_platform_tests(device_logs)
        cross_platform_risks = []
        risk_score = 0
        
        # Network security checks
        if device_logs.dig('network', 'proxy_enabled')
          cross_platform_risks << 'PROXY_DETECTED'
          risk_score += 10
        end
        
        if device_logs.dig('network', 'vpn_active')
          cross_platform_risks << 'VPN_ACTIVE'
          risk_score += 5
        end
        
        # Certificate checks
        custom_cas = device_logs.dig('network', 'custom_certificates') || []
        if custom_cas.any?
          cross_platform_risks << 'CUSTOM_CA_CERTIFICATES'
          risk_score += 15
        end
        
        {
          test_name: 'Cross-Platform Security Analysis',
          platform: 'cross_platform',
          status: determine_test_status(risk_score),
          risk_score: risk_score,
          risk_factors: cross_platform_risks,
          details: {
            network_security: {
              proxy_enabled: device_logs.dig('network', 'proxy_enabled') || false,
              vpn_active: device_logs.dig('network', 'vpn_active') || false,
              custom_certificates: custom_cas.size,
              tls_version: device_logs.dig('network', 'tls_version')
            }
          },
          recommendations: generate_cross_platform_recommendations(cross_platform_risks),
          execution_time: calculate_execution_time
        }
      end
      
      # Generate test metadata
      def generate_test_metadata(options)
        {
          test_suite_version: '1.0',
          ai_root_shield_version: AiRootShield::VERSION,
          execution_timestamp: @test_start_time.utc.iso8601,
          ci_environment: detect_ci_environment,
          test_configuration: @config,
          git_information: extract_git_information,
          build_information: options[:build_info] || {}
        }
      end
      
      # Determine test status based on risk score
      def determine_test_status(risk_score)
        case risk_score
        when 0..20
          TEST_STATUSES[:passed]
        when 21..40
          TEST_STATUSES[:warning]
        when 41..70
          TEST_STATUSES[:failed]
        else
          TEST_STATUSES[:failed]
        end
      end
      
      # Generate test summary
      def generate_test_summary(test_results)
        total_tests = test_results.size
        passed_tests = test_results.count { |t| t[:status] == TEST_STATUSES[:passed] }
        failed_tests = test_results.count { |t| t[:status] == TEST_STATUSES[:failed] }
        warning_tests = test_results.count { |t| t[:status] == TEST_STATUSES[:warning] }
        
        max_risk_score = test_results.map { |t| t[:risk_score] }.max || 0
        all_risk_factors = test_results.flat_map { |t| t[:risk_factors] }.uniq
        
        {
          total_tests: total_tests,
          passed: passed_tests,
          failed: failed_tests,
          warnings: warning_tests,
          success_rate: (passed_tests.to_f / total_tests * 100).round(2),
          max_risk_score: max_risk_score,
          overall_status: determine_overall_status(max_risk_score),
          total_risk_factors: all_risk_factors.size,
          critical_risk_factors: all_risk_factors.select { |f| f.include?('CRITICAL') },
          execution_time: Time.now - @test_start_time
        }
      end
      
      # Determine pipeline result
      def determine_pipeline_result(summary)
        if @fail_on_high_risk && summary[:max_risk_score] >= @risk_threshold
          {
            result: 'FAILED',
            reason: "Risk score #{summary[:max_risk_score]} exceeds threshold #{@risk_threshold}",
            exit_code: 1
          }
        elsif summary[:failed] > 0
          {
            result: 'FAILED',
            reason: "#{summary[:failed]} security tests failed",
            exit_code: 1
          }
        elsif summary[:warnings] > 0
          {
            result: 'WARNING',
            reason: "#{summary[:warnings]} security warnings detected",
            exit_code: 0
          }
        else
          {
            result: 'PASSED',
            reason: 'All security tests passed',
            exit_code: 0
          }
        end
      end
      
      # Generate test artifacts
      def generate_test_artifacts(test_suite)
        artifacts = []
        
        # Generate detailed report
        report_file = File.join(@artifacts_path, "security_report.#{@report_format}")
        File.write(report_file, format_report(test_suite))
        artifacts << { type: 'report', path: report_file, format: @report_format }
        
        # Generate SARIF report for security tools integration
        sarif_file = File.join(@artifacts_path, 'security_results.sarif')
        File.write(sarif_file, generate_sarif_report(test_suite))
        artifacts << { type: 'sarif', path: sarif_file, format: 'sarif' }
        
        # Generate JUnit XML for CI integration
        junit_file = File.join(@artifacts_path, 'security_tests.xml')
        File.write(junit_file, generate_junit_xml(test_suite))
        artifacts << { type: 'junit', path: junit_file, format: 'xml' }
        
        artifacts
      end
      
      # Export test results
      def export_test_results(test_suite)
        # Set environment variables for CI/CD consumption
        ENV['ARS_RISK_SCORE'] = test_suite[:summary][:max_risk_score].to_s
        ENV['ARS_TEST_STATUS'] = test_suite[:pipeline_result][:result]
        ENV['ARS_CRITICAL_FACTORS'] = test_suite[:summary][:critical_risk_factors].join(',')
        
        # Output summary to console
        puts generate_console_output(test_suite)
        
        # Exit with appropriate code if configured
        if @config[:exit_on_completion]
          exit(test_suite[:pipeline_result][:exit_code])
        end
      end
      
      # Handle test errors
      def handle_test_error(error, test_suite)
        error_details = {
          test_name: 'Security Test Suite',
          status: TEST_STATUSES[:error],
          error_message: error.message,
          error_backtrace: error.backtrace&.first(10),
          execution_time: Time.now - @test_start_time
        }
        
        test_suite[:test_results] << error_details
        test_suite[:pipeline_result] = {
          result: 'ERROR',
          reason: "Test execution failed: #{error.message}",
          exit_code: 2
        }
        
        export_test_results(test_suite)
        test_suite
      end
      
      # CI/CD configuration generators
      
      def generate_github_actions_config(options)
        config = {
          'name' => 'AI Root Shield Security Tests',
          'on' => {
            'push' => { 'branches' => ['main', 'develop'] },
            'pull_request' => { 'branches' => ['main'] }
          },
          'jobs' => {
            'security-tests' => {
              'runs-on' => 'ubuntu-latest',
              'steps' => [
                {
                  'name' => 'Checkout code',
                  'uses' => 'actions/checkout@v3'
                },
                {
                  'name' => 'Setup Ruby',
                  'uses' => 'ruby/setup-ruby@v1',
                  'with' => { 'ruby-version' => '3.0' }
                },
                {
                  'name' => 'Install AI Root Shield',
                  'run' => 'gem install ai_root_shield'
                },
                {
                  'name' => 'Run Security Tests',
                  'run' => 'ai_root_shield --ci-mode --format json device_logs.json'
                },
                {
                  'name' => 'Upload Security Reports',
                  'uses' => 'actions/upload-artifact@v3',
                  'if' => 'always()',
                  'with' => {
                    'name' => 'security-reports',
                    'path' => 'security_test_artifacts/'
                  }
                }
              ]
            }
          }
        }
        
        YAML.dump(config)
      end
      
      def generate_gitlab_ci_config(options)
        config = {
          'stages' => ['security'],
          'security_tests' => {
            'stage' => 'security',
            'image' => 'ruby:3.0',
            'before_script' => [
              'gem install ai_root_shield'
            ],
            'script' => [
              'ai_root_shield --ci-mode --format json device_logs.json'
            ],
            'artifacts' => {
              'reports' => {
                'junit' => 'security_test_artifacts/security_tests.xml'
              },
              'paths' => ['security_test_artifacts/'],
              'when' => 'always'
            },
            'allow_failure' => false
          }
        }
        
        YAML.dump(config)
      end
      
      def generate_jenkins_config(options)
        # Jenkins pipeline configuration
        pipeline_script = <<~PIPELINE
          pipeline {
              agent any
              
              stages {
                  stage('Security Tests') {
                      steps {
                          script {
                              sh 'gem install ai_root_shield'
                              sh 'ai_root_shield --ci-mode --format json device_logs.json'
                          }
                      }
                      post {
                          always {
                              archiveArtifacts artifacts: 'security_test_artifacts/**/*', allowEmptyArchive: true
                              publishTestResults testResultsPattern: 'security_test_artifacts/security_tests.xml'
                          }
                      }
                  }
              }
          }
        PIPELINE
        
        pipeline_script
      end
      
      def generate_azure_devops_config(options)
        config = {
          'trigger' => ['main'],
          'pool' => { 'vmImage' => 'ubuntu-latest' },
          'steps' => [
            {
              'task' => 'UseRubyVersion@0',
              'inputs' => { 'versionSpec' => '3.0' }
            },
            {
              'script' => 'gem install ai_root_shield',
              'displayName' => 'Install AI Root Shield'
            },
            {
              'script' => 'ai_root_shield --ci-mode --format json device_logs.json',
              'displayName' => 'Run Security Tests'
            },
            {
              'task' => 'PublishTestResults@2',
              'inputs' => {
                'testResultsFormat' => 'JUnit',
                'testResultsFiles' => 'security_test_artifacts/security_tests.xml'
              }
            }
          ]
        }
        
        YAML.dump(config)
      end
      
      def generate_circleci_config(options)
        config = {
          'version' => 2.1,
          'jobs' => {
            'security-tests' => {
              'docker' => [{ 'image' => 'cimg/ruby:3.0' }],
              'steps' => [
                'checkout',
                {
                  'run' => {
                    'name' => 'Install AI Root Shield',
                    'command' => 'gem install ai_root_shield'
                  }
                },
                {
                  'run' => {
                    'name' => 'Run Security Tests',
                    'command' => 'ai_root_shield --ci-mode --format json device_logs.json'
                  }
                },
                {
                  'store_artifacts' => {
                    'path' => 'security_test_artifacts',
                    'destination' => 'security-reports'
                  }
                }
              ]
            }
          },
          'workflows' => {
            'security-workflow' => {
              'jobs' => ['security-tests']
            }
          }
        }
        
        YAML.dump(config)
      end
      
      # Utility methods
      
      def calculate_execution_time
        Time.now - @test_start_time
      end
      
      def determine_overall_status(max_risk_score)
        case max_risk_score
        when 0..20
          'SECURE'
        when 21..40
          'MODERATE_RISK'
        when 41..70
          'HIGH_RISK'
        else
          'CRITICAL_RISK'
        end
      end
      
      def detect_ci_environment
        ci_indicators = {
          'GITHUB_ACTIONS' => 'GitHub Actions',
          'GITLAB_CI' => 'GitLab CI',
          'JENKINS_URL' => 'Jenkins',
          'AZURE_HTTP_USER_AGENT' => 'Azure DevOps',
          'CIRCLECI' => 'CircleCI',
          'TRAVIS' => 'Travis CI'
        }
        
        ci_indicators.each do |env_var, platform|
          return platform if ENV[env_var]
        end
        
        'Unknown'
      end
      
      def extract_git_information
        git_info = {}
        
        begin
          git_info[:commit_sha] = `git rev-parse HEAD`.strip
          git_info[:branch] = `git rev-parse --abbrev-ref HEAD`.strip
          git_info[:commit_message] = `git log -1 --pretty=%B`.strip
          git_info[:author] = `git log -1 --pretty=%an`.strip
        rescue StandardError
          git_info[:error] = 'Git information not available'
        end
        
        git_info
      end
      
      def format_report(test_suite)
        case @report_format
        when 'json'
          JSON.pretty_generate(test_suite)
        when 'yaml'
          YAML.dump(test_suite)
        else
          JSON.pretty_generate(test_suite)
        end
      end
      
      def generate_sarif_report(test_suite)
        # Generate SARIF (Static Analysis Results Interchange Format) report
        sarif = {
          '$schema' => 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
          'version' => '2.1.0',
          'runs' => [
            {
              'tool' => {
                'driver' => {
                  'name' => 'AI Root Shield',
                  'version' => AiRootShield::VERSION,
                  'informationUri' => 'https://github.com/ahmetxhero/ai-root-shield'
                }
              },
              'results' => convert_to_sarif_results(test_suite[:test_results])
            }
          ]
        }
        
        JSON.pretty_generate(sarif)
      end
      
      def generate_junit_xml(test_suite)
        # Generate JUnit XML for CI/CD integration
        xml = <<~XML
          <?xml version="1.0" encoding="UTF-8"?>
          <testsuites name="AI Root Shield Security Tests" tests="#{test_suite[:summary][:total_tests]}" failures="#{test_suite[:summary][:failed]}" time="#{test_suite[:summary][:execution_time]}">
        XML
        
        test_suite[:test_results].each do |test|
          xml += generate_junit_test_case(test)
        end
        
        xml += "</testsuites>\n"
        xml
      end
      
      def generate_console_output(test_suite)
        output = <<~OUTPUT
          
          ═══════════════════════════════════════════════════════════════
                        AI Root Shield Security Test Results
          ═══════════════════════════════════════════════════════════════
          
          Overall Status: #{test_suite[:pipeline_result][:result]}
          Max Risk Score: #{test_suite[:summary][:max_risk_score]}/100
          Tests Run: #{test_suite[:summary][:total_tests]}
          Passed: #{test_suite[:summary][:passed]}
          Failed: #{test_suite[:summary][:failed]}
          Warnings: #{test_suite[:summary][:warnings]}
          
          Critical Risk Factors: #{test_suite[:summary][:critical_risk_factors].size}
          #{test_suite[:summary][:critical_risk_factors].map { |f| "  • #{f}" }.join("\n")}
          
          Execution Time: #{test_suite[:summary][:execution_time].round(2)}s
          
          Artifacts Generated:
          #{test_suite[:artifacts].map { |a| "  • #{a[:path]} (#{a[:format]})" }.join("\n")}
          
          ═══════════════════════════════════════════════════════════════
        OUTPUT
        
        output
      end
      
      # Placeholder methods for formatting test results
      
      def format_safetynet_test_results(safetynet_data)
        safetynet_data
      end
      
      def format_play_integrity_test_results(play_integrity_data)
        play_integrity_data
      end
      
      def format_hardware_test_results(hardware_data)
        hardware_data
      end
      
      def format_system_integrity_test_results(system_data)
        system_data
      end
      
      def format_jailbreak_test_results(jailbreak_data)
        jailbreak_data
      end
      
      def format_code_signing_test_results(code_signing_data)
        code_signing_data
      end
      
      def format_sandbox_test_results(sandbox_data)
        sandbox_data
      end
      
      def format_dyld_test_results(dyld_data)
        dyld_data
      end
      
      def generate_android_test_recommendations(results)
        []
      end
      
      def generate_ios_test_recommendations(results)
        []
      end
      
      def generate_generic_test_recommendations(risk_factors)
        []
      end
      
      def generate_cross_platform_recommendations(risk_factors)
        []
      end
      
      def convert_to_sarif_results(test_results)
        []
      end
      
      def generate_junit_test_case(test)
        ""
      end
    end
  end
end
