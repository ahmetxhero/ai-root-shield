# AI Root Shield - Behavioral Analysis Models

This directory contains ONNX models for AI-powered behavioral analysis.

## Model Architecture

The behavioral analysis model (`behavioral_model.onnx`) is designed to analyze device behavior patterns and detect anomalies that may indicate compromise or emulation.

### Input Features (8 dimensions)

1. **File Access Entropy** (0.0-1.0): Shannon entropy of file access patterns
2. **Sensor Consistency Score** (0.0-1.0): Consistency of sensor data with real device behavior
3. **Hardware Fingerprint Score** (0.0-1.0): Hardware characteristics analysis
4. **Process Behavior Score** (0.0-1.0): Process execution patterns analysis
5. **Network Pattern Score** (0.0-1.0): Network behavior analysis
6. **Timing Analysis Score** (0.0-1.0): Event timing pattern analysis
7. **System Call Entropy** (0.0-1.0): System call distribution entropy
8. **Memory Access Pattern** (0.0-1.0): Memory usage pattern analysis

### Output

- **Risk Score** (0.0-1.0): Behavioral risk assessment
- **Confidence** (0.0-1.0): Model confidence in the prediction

## Model Training

The model should be trained on labeled datasets containing:
- Legitimate device telemetry data
- Emulator/simulator data
- Compromised device data
- Synthetic attack scenarios

## Usage

The model is automatically loaded by `AiBehavioralAnalyzer` if present in this directory. If the model file is not available, the analyzer falls back to rule-based analysis.

## Creating Your Own Model

To create a custom behavioral analysis model:

1. Collect training data with the 8 input features
2. Train using your preferred ML framework (TensorFlow, PyTorch, etc.)
3. Export to ONNX format as `behavioral_model.onnx`
4. Place in this directory

Example Python code for model creation:

```python
import onnx
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType

# Train your model
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# Convert to ONNX
initial_type = [('input', FloatTensorType([None, 8]))]
onnx_model = convert_sklearn(model, initial_types=initial_type)

# Save model
with open("behavioral_model.onnx", "wb") as f:
    f.write(onnx_model.SerializeToString())
```

## Security Considerations

- Models should be validated for adversarial robustness
- Regular retraining is recommended as attack techniques evolve
- Consider model versioning for production deployments
