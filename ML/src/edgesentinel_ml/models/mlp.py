"""Small Keras MLP for binary flow classification (target: INT8 TFLite Micro on ESP32-S3).

Only TFLM-friendly layers: Dense + ReLU, sigmoid output.
"""
from __future__ import annotations

import numpy as np


def build_mlp(n_inputs: int, hidden: tuple[int, ...] = (32, 16), lr: float = 1e-3):
    import keras
    from keras import layers

    model = keras.Sequential([keras.Input(shape=(n_inputs,))]
                             + [layers.Dense(h, activation="relu") for h in hidden]
                             + [layers.Dense(1, activation="sigmoid")])
    model.compile(optimizer=keras.optimizers.Adam(lr), loss="binary_crossentropy",
                  metrics=[keras.metrics.AUC(name="auc")])
    return model


def train_mlp(Xtr: np.ndarray, ytr: np.ndarray, Xho: np.ndarray, yho: np.ndarray, *,
              hidden: tuple[int, ...] = (32, 16), epochs: int = 100, batch_size: int = 4096,
              patience: int = 4, seed: int = 42, verbose: int = 0):
    """Train to convergence with balanced class weights.

    Early stopping and learning-rate reduction watch a held-out part of TRAIN (never validation).
    Returns the model, the number of epochs run, and whether early stopping ended training.
    """
    import keras

    keras.utils.set_random_seed(seed)
    n1 = ytr.mean()
    class_weight = {0: 0.5 / (1 - n1), 1: 0.5 / n1}
    model = build_mlp(Xtr.shape[1], hidden)
    hist = model.fit(Xtr, ytr, validation_data=(Xho, yho), epochs=epochs, batch_size=batch_size,
                     class_weight=class_weight, verbose=verbose,
                     callbacks=[
                         keras.callbacks.ReduceLROnPlateau(monitor="val_loss", factor=0.3, patience=2,
                                                           min_lr=1e-5),
                         keras.callbacks.EarlyStopping(monitor="val_loss", patience=patience,
                                                       restore_best_weights=True),
                     ])
    ran = len(hist.history["loss"])
    return model, ran, ran < epochs


def predict(model, X: np.ndarray) -> np.ndarray:
    return model.predict(X, batch_size=65536, verbose=0).ravel()
