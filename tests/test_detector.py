import joblib
import numpy as np
import pandas as pd
import pytest
import torch
from src.autoencoder import DDoSAutoencoder

FEATURES = [
    'total_packets',
    'total_bytes',
    'duration_sec',
    'flow_bytes_per_sec',
    'flow_packets_per_sec',
    'avg_packet_size',
    'flows_count_of_src_ip',
]


@pytest.fixture(scope='module')
def artifacts():
    scaler = joblib.load('models/scaler.pkl')
    with open('models/threshold.txt', 'r') as f:
        threshold = float(f.read().strip())

    model = DDoSAutoencoder(input_dim=len(FEATURES))
    model.load_state_dict(torch.load('models/ddos_model.pth', map_location='cpu'))
    model.eval()
    return model, scaler, threshold


def compute_mse(model, scaler, sample_array):
    scaled = scaler.transform(sample_array)
    tensor = torch.FloatTensor(scaled)
    with torch.no_grad():
        reconstructed = model(tensor)
        mse = torch.mean((tensor - reconstructed) ** 2, dim=1).item()
    return mse


def test_artifacts_integrity(artifacts):
    model, scaler, threshold = artifacts
    assert scaler.n_features_in_ == len(FEATURES)
    assert threshold > 0


def test_benign_traffic_below_threshold(artifacts):
    model, scaler, threshold = artifacts
    df = pd.read_csv(
        'data/data.csv',
        header=0,
        names=[
            'timestamp',
            'datapath_id',
            'ip_src',
            'ip_dst',
            'in_port',
            'protocol',
            'total_packets',
            'total_bytes',
            'duration_sec',
            'flow_bytes_per_sec',
            'flow_packets_per_sec',
            'avg_packet_size',
            'flows_count_of_src_ip',
            'label',
        ],
    )
    normal_sample = df[df['label'] == 0][FEATURES].iloc[[0]].values
    mse = compute_mse(model, scaler, normal_sample)
    assert (
        mse <= threshold
    ), f'False positive! Benign MSE ({mse:.5f}) > threshold ({threshold:.5f})'


def test_ddos_flood_above_threshold(artifacts):
    model, scaler, threshold = artifacts
    attack_sample = np.array([[50000, 3000000, 1.0, 3000000.0, 50000.0, 60.0, 150]])
    mse = compute_mse(model, scaler, attack_sample)
    assert (
        mse > threshold
    ), f'False negative! Attack MSE ({mse:.5f}) <= threshold ({threshold:.5f})'