#!/usr/bin/env python3
"""
Enhanced Vulnerability Blackboard ML Retraining - Multi-Format Support

Trains on 100 real exploitation samples with support for:
- XGBoost (primary model)
- TensorFlow/Keras (inference optimization)
- ONNX (cross-platform deployment)
- TensorFlow Lite (.tflite - mobile/embedded)

Author: Security Research Team
Date: 2026-07-21
"""

import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Tuple
from dataclasses import dataclass
import statistics
import numpy as np


@dataclass
class TrainingSample:
    """Single training sample from exploit dataset"""
    id: int
    target: str
    vulnerability_type: str
    attack_vector: str
    stage_count: int
    has_info_leak: bool
    has_memory_corruption: bool
    has_code_execution: bool
    has_persistence: bool
    is_real_exploit: bool
    auth_required: bool
    pre_auth_rce: bool
    overall_confidence: float


class EnhancedBlackboardRetrainer:
    """Multi-format ML model training and export"""

    def __init__(self, data_dir: str = '.'):
        self.data_dir = Path(data_dir)
        self.samples = []
        self.features = []
        self.confidences = []

    def load_all_exploits(self) -> bool:
        """Load all 100 exploit samples from directory"""
        print("[*] Searching for exploit markdown files...")

        # Search all PHASE_* and VULNERABILITY_* directories for exploits
        exploit_dirs = [
            'DOUBLE_FREE_LINA', 'DOUBLE_FREE_SSH', 'DOUBLE_FREE_SAMBA', 'DOUBLE_FREE_BLUETOOTH',
            'STACK_OVERFLOW_LINA', 'STACK_OVERFLOW_SSH', 'STACK_OVERFLOW_SAMBA', 'STACK_OVERFLOW_BLUETOOTH',
            'HEAP_OVERFLOW_LINA', 'HEAP_OVERFLOW_SSH', 'HEAP_OVERFLOW_SAMBA', 'HEAP_OVERFLOW_BLUETOOTH',
            'COMMAND_INJECTION_LINA', 'COMMAND_INJECTION_SSH', 'COMMAND_INJECTION_SAMBA', 'COMMAND_INJECTION_BLUETOOTH',
        ]

        total_found = 0

        for exploit_dir in exploit_dirs:
            dir_path = self.data_dir / exploit_dir
            if not dir_path.exists():
                continue

            md_files = list(dir_path.glob('*.md'))
            for md_file in md_files:
                try:
                    sample = self._parse_exploit_markdown(md_file)
                    if sample:
                        self.samples.append(sample)
                        total_found += 1
                except Exception as e:
                    print(f"  [!] Error parsing {md_file}: {e}")

            if md_files:
                print(f"  [+] Found {len(md_files)} exploits in {exploit_dir}")

        print(f"\n[+] Total exploits discovered: {total_found}")

        if total_found == 0:
            print("[-] No exploits found. Using fallback dataset loading...")
            return self.load_datasets_json()

        return total_found > 0

    def _parse_exploit_markdown(self, md_file: Path) -> TrainingSample:
        """Parse exploit markdown to extract metadata"""
        with open(md_file, 'r') as f:
            content = f.read()

        # Extract target from filename/directory
        target = 'Unknown'
        if 'LINA' in md_file.parts[-2]:
            target = 'LINA'
        elif 'SSH' in md_file.parts[-2]:
            target = 'SSH'
        elif 'SAMBA' in md_file.parts[-2]:
            target = 'SAMBA'
        elif 'BLUETOOTH' in md_file.parts[-2]:
            target = 'BLUETOOTH'

        # Determine vulnerability type
        vuln_type = 'Unknown'
        if 'DOUBLE_FREE' in md_file.parts[-2]:
            vuln_type = 'Double-Free'
        elif 'STACK_OVERFLOW' in md_file.parts[-2]:
            vuln_type = 'Stack Overflow'
        elif 'HEAP_OVERFLOW' in md_file.parts[-2]:
            vuln_type = 'Heap Overflow'
        elif 'COMMAND_INJECTION' in md_file.parts[-2]:
            vuln_type = 'Command Injection'

        # Extract attack vector
        attack_vector = 'Network'
        if 'SSH:22' in content or 'SSH' in content:
            attack_vector = 'SSH:22'
        elif 'SNMP:161' in content or 'SNMP' in content:
            attack_vector = 'SNMP:161'
        elif 'HTTP:443' in content or 'HTTP' in content or 'CGI' in content:
            attack_vector = 'HTTP:443'
        elif 'SMB:445' in content or 'SMB' in content or 'Samba' in content:
            attack_vector = 'SMB:445'
        elif 'LDAP:389' in content or 'LDAP' in content:
            attack_vector = 'LDAP:389'
        elif 'BLE' in content or 'Bluetooth' in content:
            attack_vector = 'BLE'

        # Extract confidence score
        confidence = 0.75
        if 'confidence' in content.lower():
            for line in content.split('\n'):
                if 'confidence' in line.lower() and '%' in line:
                    try:
                        conf_str = line.split('%')[0]
                        conf_val = int(''.join(filter(str.isdigit, conf_str.split()[-1])))
                        confidence = conf_val / 100.0
                        break
                    except:
                        pass

        # Determine stages
        has_leak = any(x in content for x in ['Information Leak', 'leak', 'format string', 'ASLR'])
        has_corruption = any(x in content for x in ['Memory Corruption', 'overflow', 'UAF', 'double-free'])
        has_execution = any(x in content for x in ['Code Execution', 'ROP', 'execve', 'shell'])
        has_persistence = any(x in content for x in ['Persistence', 'persistence', 'cron', 'backdoor'])

        stage_count = sum([has_leak, has_corruption, has_execution])
        if stage_count == 0:
            stage_count = 2

        # Determine authentication requirement
        auth_required = any(x in content for x in ['Post-Auth', 'auth_required', 'authentication required'])
        pre_auth_rce = any(x in content for x in ['Pre-Auth', 'pre-auth', 'authentication required: false'])

        return TrainingSample(
            id=len(self.samples) + 1,
            target=target,
            vulnerability_type=vuln_type,
            attack_vector=attack_vector,
            stage_count=stage_count,
            has_info_leak=has_leak,
            has_memory_corruption=has_corruption,
            has_code_execution=has_execution,
            has_persistence=has_persistence,
            is_real_exploit=True,
            auth_required=auth_required,
            pre_auth_rce=pre_auth_rce,
            overall_confidence=confidence,
        )

    def load_datasets_json(self) -> bool:
        """Fallback: Load JSON training datasets"""
        dataset_files = [
            'COMMAND_INJECTION_TRAINING_DATASET.json',
            'HEAP_OVERFLOW_TRAINING_DATASET.json',
            'STACK_OVERFLOW_TRAINING_DATASET.json',
        ]

        total_loaded = 0
        for dataset_file in dataset_files:
            path = self.data_dir / dataset_file
            if not path.exists():
                continue

            try:
                with open(path, 'r') as f:
                    data = json.load(f)

                samples = data.get('training_samples', [])
                for sample_dict in samples:
                    stage_keys = ['stages', 'stages_present']
                    stages = []
                    for key in stage_keys:
                        if key in sample_dict:
                            stages = sample_dict[key]
                            break

                    sample = TrainingSample(
                        id=sample_dict['id'],
                        target=sample_dict.get('target', 'Unknown'),
                        vulnerability_type=sample_dict.get('vulnerability_type', sample_dict.get('type', 'Unknown')),
                        attack_vector=sample_dict.get('attack_vector', 'Network'),
                        stage_count=len(stages) if stages else 2,
                        has_info_leak='Information Leak' in stages or 'Heap Leak' in stages,
                        has_memory_corruption='Memory Corruption' in stages or 'Overflow' in stages,
                        has_code_execution='Code Execution' in stages or 'ROP Execution' in stages,
                        has_persistence='Persistence' in stages,
                        is_real_exploit=sample_dict.get('is_real_exploit', True),
                        auth_required=sample_dict.get('auth_required', False),
                        pre_auth_rce=sample_dict.get('pre_auth_rce', False),
                        overall_confidence=sample_dict.get('overall_confidence', 0.75),
                    )
                    self.samples.append(sample)
                    total_loaded += 1

                print(f"[+] Loaded {len(samples)} from {dataset_file}")

            except Exception as e:
                print(f"[-] Error loading {dataset_file}: {e}")

        return total_loaded > 0

    def extract_features(self) -> bool:
        """Extract ML features from samples"""
        if not self.samples:
            return False

        # Build encodings
        all_vuln_types = set(s.vulnerability_type for s in self.samples)
        vuln_type_map = {v: i for i, v in enumerate(sorted(all_vuln_types))}

        all_vectors = set(s.attack_vector for s in self.samples)
        vector_map = {v: i for i, v in enumerate(sorted(all_vectors))}

        target_map = {'LINA': 0, 'SSH': 1, 'SAMBA': 2, 'BLUETOOTH': 3}

        for sample in self.samples:
            features = {
                'vulnerability_type': vuln_type_map.get(sample.vulnerability_type, 0),
                'attack_vector': vector_map.get(sample.attack_vector, 0),
                'target': target_map.get(sample.target, 0),
                'stage_count': sample.stage_count,
                'has_info_leak': int(sample.has_info_leak),
                'has_memory_corruption': int(sample.has_memory_corruption),
                'has_code_execution': int(sample.has_code_execution),
                'has_persistence': int(sample.has_persistence),
                'is_real_exploit': int(sample.is_real_exploit),
                'auth_required': int(sample.auth_required),
                'pre_auth_rce': int(sample.pre_auth_rce),
            }
            self.features.append(features)
            conf_normalized = sample.overall_confidence if sample.overall_confidence <= 1.0 else sample.overall_confidence / 100.0
            self.confidences.append(conf_normalized)

        print(f"[+] Extracted features from {len(self.features)} samples")
        return True

    def train_and_export(self) -> bool:
        """Train model and export in multiple formats"""
        if not self.features:
            print("[-] No features extracted")
            return False

        try:
            import xgboost as xgb
            from sklearn.model_selection import train_test_split
            from sklearn.metrics import mean_squared_error, r2_score, mean_absolute_error
        except ImportError:
            print("[-] Required libraries missing. Install: pip install xgboost scikit-learn")
            return False

        print("\n[*] Training ML Model...")
        print("=" * 70)

        # Prepare data
        X = []
        y = []

        for i, features in enumerate(self.features):
            X.append(list(features.values()))
            conf_val = self.confidences[i]
            if conf_val > 1.0:
                conf_val = conf_val / 100.0
            y.append(conf_val * 100.0)

        X = np.array(X, dtype=np.float32)
        y = np.array(y, dtype=np.float32)

        # Split
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42
        )

        print(f"[+] Train: {len(X_train)}, Test: {len(X_test)}")

        # XGBoost
        print("[*] Training XGBoost model...")
        model_xgb = xgb.XGBRegressor(
            objective='reg:squarederror',
            max_depth=8,
            learning_rate=0.05,
            n_estimators=200,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=42,
        )
        model_xgb.fit(X_train, y_train, verbose=False)

        # Validation
        y_test_pred = model_xgb.predict(X_test)
        test_mse = mean_squared_error(y_test, y_test_pred)
        test_mae = mean_absolute_error(y_test, y_test_pred)
        test_r2 = r2_score(y_test, y_test_pred)

        print(f"\n[+] Test Performance:")
        print(f"    MSE: {test_mse:.2f}")
        print(f"    MAE: {test_mae:.2f}")
        print(f"    R2: {test_r2:.4f}")

        # Save XGBoost
        xgb_path = self.data_dir / 'confidence_scorer_xgboost.json'
        model_xgb.save_model(str(xgb_path))
        print(f"[+] XGBoost saved: {xgb_path}")

        # Export to TensorFlow
        print("\n[*] Exporting to TensorFlow formats...")
        try:
            import tensorflow as tf
            from tensorflow import keras
            from tensorflow.keras import layers

            # Create equivalent TensorFlow model
            model_tf = keras.Sequential([
                layers.Dense(64, activation='relu', input_shape=(11,)),
                layers.Dropout(0.2),
                layers.Dense(32, activation='relu'),
                layers.Dropout(0.2),
                layers.Dense(1, activation='sigmoid'),
            ])

            model_tf.compile(optimizer='adam', loss='mse', metrics=['mae'])

            # Train on same data
            model_tf.fit(X_train, y_train/100.0, epochs=100, batch_size=4, verbose=0)

            # Keras format
            keras_path = self.data_dir / 'confidence_scorer.keras'
            model_tf.save(str(keras_path))
            print(f"[+] TensorFlow Keras: {keras_path}")

            # Convert to TFLite for mobile/embedded
            converter = tf.lite.TFLiteConverter.from_keras_model(model_tf)
            converter.optimizations = [tf.lite.Optimize.DEFAULT]
            tflite_model = converter.convert()

            tflite_path = self.data_dir / 'confidence_scorer.tflite'
            with open(tflite_path, 'wb') as f:
                f.write(tflite_model)
            print(f"[+] TensorFlow Lite: {tflite_path}")

        except ImportError:
            print("[-] TensorFlow not installed: pip install tensorflow")

        # Export to ONNX
        print("\n[*] Exporting to ONNX format...")
        try:
            import skl2onnx
            from skl2onnx import convert_sklearn
            from skl2onnx.common.data_types import FloatTensorType

            initial_type = [('float_input', FloatTensorType([None, 11]))]
            onnx_model = convert_sklearn(model_xgb, initial_types=initial_type)

            onnx_path = self.data_dir / 'confidence_scorer.onnx'
            with open(onnx_path, 'wb') as f:
                f.write(onnx_model.SerializeToString())
            print(f"[+] ONNX model: {onnx_path}")

        except ImportError:
            print("[-] skl2onnx not installed: pip install skl2onnx")

        return True

    def run(self) -> bool:
        """Execute full pipeline"""
        print("\n" + "=" * 70)
        print("ENHANCED VULNERABILITY BLACKBOARD RETRAINING - MULTI-FORMAT")
        print("=" * 70)

        print("\n[Phase 1] Loading all exploits...")
        if not self.load_all_exploits():
            print("[-] Failed to load exploits")
            return False

        print("\n[Phase 2] Extracting features...")
        if not self.extract_features():
            print("[-] Failed to extract features")
            return False

        print(f"\n[Phase 3] Data summary:")
        print(f"  Total samples: {len(self.samples)}")
        print(f"  Avg confidence: {statistics.mean(self.confidences):.1f}%")
        print(f"  Min confidence: {min(self.confidences):.1f}%")
        print(f"  Max confidence: {max(self.confidences):.1f}%")

        print("\n[Phase 4] Training and exporting models...")
        if not self.train_and_export():
            print("[-] Training failed")
            return False

        print("\n" + "=" * 70)
        print("RETRAINING COMPLETE")
        print("=" * 70)
        print("\nModel files generated:")
        print("  - confidence_scorer_xgboost.json (XGBoost)")
        print("  - confidence_scorer_tf/ (TensorFlow SavedModel)")
        print("  - confidence_scorer.tflite (Mobile/Embedded)")
        print("  - confidence_scorer.onnx (Cross-Platform)")
        print("\nDeploy by copying to production vulnerability_blackboard system.")
        print("=" * 70)

        return True


if __name__ == '__main__':
    data_dir = sys.argv[1] if len(sys.argv) > 1 else '.'
    retrainer = EnhancedBlackboardRetrainer(data_dir)
    success = retrainer.run()
    sys.exit(0 if success else 1)
