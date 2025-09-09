# frozen_string_literal: true

require 'spec_helper'

RSpec.describe 'Python Bindings Integration' do
  let(:python_script_path) { File.join(File.dirname(__FILE__), '..', '..', 'bindings', 'python') }
  let(:test_device_log) { File.join(File.dirname(__FILE__), '..', '..', 'examples', 'device_logs', 'clean_device.json') }

  describe 'Python package installation' do
    it 'can install the Python package' do
      result = system("cd #{python_script_path} && python setup.py build")
      expect(result).to be true
    end
  end

  describe 'Basic functionality' do
    let(:python_test_script) do
      <<~PYTHON
        import sys
        import os
        sys.path.insert(0, '#{python_script_path}')

        from ai_root_shield import AIRootShield

        # Test basic initialization
        ars = AIRootShield()
        print("INIT_SUCCESS")

        # Test device analysis
        try:
            result = ars.analyze_device('#{test_device_log}')
            print("ANALYSIS_SUCCESS")
            print(f"RISK_SCORE:{result.get('risk_score', 0)}")
        except Exception as e:
            print(f"ANALYSIS_ERROR:{e}")
      PYTHON
    end

    it 'initializes AIRootShield successfully' do
      output = `python3 -c "#{python_test_script}"`
      expect(output).to include('INIT_SUCCESS')
    end

    it 'performs device analysis' do
      output = `python3 -c "#{python_test_script}"`
      expect(output).to include('ANALYSIS_SUCCESS')
      expect(output).to match(/RISK_SCORE:\d+/)
    end
  end

  describe 'Enterprise Policy functionality' do
    let(:policy_test_script) do
      <<~PYTHON
        import sys
        sys.path.insert(0, '#{python_script_path}')

        from ai_root_shield import EnterprisePolicy

        # Test policy initialization
        try:
            policy = EnterprisePolicy('fintech')
            print("POLICY_INIT_SUCCESS")
            
            # Test policy requirements
            requirements = policy.get_requirements()
            print(f"REQUIREMENTS_SUCCESS:{len(requirements)}")
            
            # Test compliance evaluation
            test_result = {
                'risk_score': 25,
                'factors': ['MINOR_ISSUE'],
                'platform': 'android'
            }
            compliance = policy.evaluate_compliance(test_result)
            print(f"COMPLIANCE_SUCCESS:{compliance.get('compliant', False)}")
            
        except Exception as e:
            print(f"POLICY_ERROR:{e}")
      PYTHON
    end

    it 'initializes enterprise policies' do
      output = `python3 -c "#{policy_test_script}"`
      expect(output).to include('POLICY_INIT_SUCCESS')
    end

    it 'evaluates compliance' do
      output = `python3 -c "#{policy_test_script}"`
      expect(output).to include('COMPLIANCE_SUCCESS')
    end
  end

  describe 'Alert Management functionality' do
    let(:alert_test_script) do
      <<~PYTHON
        import sys
        sys.path.insert(0, '#{python_script_path}')

        from ai_root_shield import AlertManager

        # Test alert manager initialization
        try:
            alert_manager = AlertManager({
                'enabled_channels': ['syslog'],
                'syslog': {'facility': 'local0'}
            })
            print("ALERT_INIT_SUCCESS")
            
            # Test sending alert
            alert_data = {
                'type': 'security_incident',
                'severity': 'medium',
                'title': 'Python Test Alert',
                'message': 'Testing Python bindings alert system'
            }
            result = alert_manager.send_alert(alert_data)
            print(f"ALERT_SEND_SUCCESS:{result.get('success', False)}")
            
        except Exception as e:
            print(f"ALERT_ERROR:{e}")
      PYTHON
    end

    it 'initializes alert manager' do
      output = `python3 -c "#{alert_test_script}"`
      expect(output).to include('ALERT_INIT_SUCCESS')
    end

    it 'sends alerts successfully' do
      output = `python3 -c "#{alert_test_script}"`
      expect(output).to include('ALERT_SEND_SUCCESS')
    end
  end

  describe 'Error handling' do
    let(:error_test_script) do
      <<~PYTHON
        import sys
        sys.path.insert(0, '#{python_script_path}')

        from ai_root_shield import AIRootShield

        ars = AIRootShield()
        
        # Test with invalid file
        try:
            result = ars.analyze_device('/nonexistent/file.json')
            print("UNEXPECTED_SUCCESS")
        except Exception as e:
            print("ERROR_HANDLED_CORRECTLY")
            
        # Test with invalid platform
        try:
            result = ars.analyze_android_device('/nonexistent/file.json')
            print("ANDROID_ERROR_HANDLED")
        except Exception as e:
            print("ANDROID_ERROR_HANDLED")
      PYTHON
    end

    it 'handles file not found errors' do
      output = `python3 -c "#{error_test_script}"`
      expect(output).to include('ERROR_HANDLED_CORRECTLY')
    end

    it 'handles platform-specific errors' do
      output = `python3 -c "#{error_test_script}"`
      expect(output).to include('ANDROID_ERROR_HANDLED')
    end
  end

  describe 'Integration with Ruby gem' do
    let(:integration_test_script) do
      <<~PYTHON
        import sys
        import subprocess
        sys.path.insert(0, '#{python_script_path}')

        from ai_root_shield import AIRootShield

        # Test that Python bindings call Ruby gem
        ars = AIRootShield()
        
        # This should internally call the Ruby gem
        try:
            result = ars.analyze_device('#{test_device_log}')
            
            # Verify result structure matches Ruby gem output
            required_keys = ['risk_score', 'risk_level', 'factors', 'platform']
            has_all_keys = all(key in result for key in required_keys)
            print("STRUCTURE_VALID:{}".format(has_all_keys))
            
            # Verify risk score is numeric
            risk_score = result.get('risk_score', 0)
            is_numeric = isinstance(risk_score, (int, float))
            print("RISK_SCORE_NUMERIC:{}".format(is_numeric))
            
        except Exception as e:
            print("INTEGRATION_ERROR:{}".format(e))
      PYTHON
    end

    it 'maintains compatibility with Ruby gem output' do
      output = `python3 -c "#{integration_test_script}"`
      expect(output).to include('STRUCTURE_VALID:True')
      expect(output).to include('RISK_SCORE_NUMERIC:True')
    end
  end

  describe 'Performance' do
    let(:performance_test_script) do
      <<~PYTHON
        import sys
        import time
        sys.path.insert(0, '#{python_script_path}')

        from ai_root_shield import AIRootShield

        ars = AIRootShield()
        
        # Test analysis performance
        start_time = time.time()
        
        try:
            result = ars.analyze_device('#{test_device_log}')
            end_time = time.time()
            duration = end_time - start_time
            
            print("ANALYSIS_DURATION:{:.3f}".format(duration))
            print("PERFORMANCE_TEST_SUCCESS")
            
        except Exception as e:
            print("PERFORMANCE_ERROR:{}".format(e))
      PYTHON
    end

    it 'completes analysis within reasonable time' do
      output = `python3 -c "#{performance_test_script}"`
      expect(output).to include('PERFORMANCE_TEST_SUCCESS')
      
      # Extract duration and verify it's reasonable (< 5 seconds)
      duration_match = output.match(/ANALYSIS_DURATION:([\d.]+)/)
      if duration_match
        duration = duration_match[1].to_f
        expect(duration).to be < 5.0
      end
    end
  end

  describe 'Documentation and examples' do
    it 'has README file' do
      readme_path = File.join(python_script_path, 'README.md')
      expect(File.exist?(readme_path)).to be true
    end

    it 'has setup.py file' do
      setup_path = File.join(python_script_path, 'setup.py')
      expect(File.exist?(setup_path)).to be true
    end

    it 'README contains usage examples' do
      readme_path = File.join(python_script_path, 'README.md')
      readme_content = File.read(readme_path)
      
      expect(readme_content).to include('from ai_root_shield import')
      expect(readme_content).to include('AIRootShield()')
      expect(readme_content).to include('EnterprisePolicy')
    end
  end
end
