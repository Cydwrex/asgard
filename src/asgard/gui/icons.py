"""Small vector icons drawn with QPainter, and the application logo.

Drawing the toolbar icons in code keeps them sharp at any scale factor and
needs no image-format plugin in the packaged build.
"""

from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

from asgard.resources import resource_path

_SIZE = 64  # drawing canvas; Qt scales the pixmap down to the button size


def _canvas() -> tuple[QPixmap, QPainter]:
    pixmap = QPixmap(_SIZE, _SIZE)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    return pixmap, painter


def gear_icon(color: str) -> QIcon:
    """Settings gear with eight teeth."""
    pixmap, painter = _canvas()
    centre = QPointF(_SIZE / 2, _SIZE / 2)
    body = QPainterPath()
    body.addEllipse(centre, 20, 20)
    for i in range(8):
        tooth = QPainterPath()
        tooth.addRoundedRect(QRectF(-6, -30, 12, 14), 2, 2)
        angle = math.radians(i * 45)
        cos, sin = math.cos(angle), math.sin(angle)
        mapped = QPainterPath()
        for j in range(tooth.elementCount()):
            e = tooth.elementAt(j)
            point = QPointF(centre.x() + e.x * cos - e.y * sin, centre.y() + e.x * sin + e.y * cos)
            if e.isMoveTo():
                mapped.moveTo(point)
            else:
                mapped.lineTo(point)
        body = body.united(mapped)
    hole = QPainterPath()
    hole.addEllipse(centre, 9, 9)
    painter.fillPath(body.subtracted(hole), QColor(color))
    painter.end()
    return QIcon(pixmap)


def info_icon(color: str) -> QIcon:
    """Letter i in a circle (About)."""
    pixmap, painter = _canvas()
    painter.setPen(QPen(QColor(color), 5))
    painter.drawEllipse(QRectF(6, 6, _SIZE - 12, _SIZE - 12))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(color))
    painter.drawEllipse(QPointF(_SIZE / 2, 20), 4.5, 4.5)
    painter.drawRoundedRect(QRectF(_SIZE / 2 - 4, 28, 8, 20), 2, 2)
    painter.end()
    return QIcon(pixmap)


def logo_pixmap(size: int, *, white: bool = False) -> QPixmap:
    """The Asgard logo (navy, or white for dark backgrounds) scaled to ``size`` pixels."""
    name = "logo-white.png" if white else "logo.png"
    pixmap = QPixmap(str(resource_path("branding", name)))
    return pixmap.scaled(
        size, size, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
    )


def app_icon() -> QIcon:
    """Window and taskbar icon (navy logo on a white tile)."""
    return QIcon(str(resource_path("branding", "icon.png")))
