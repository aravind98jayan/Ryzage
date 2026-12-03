"""PDF report: the HTML report printed through Qt's own text engine (no extra packages)."""

from ryzage_gui.core import exporters


def export_pdf(report, path, similar=None):
    """Write the report as a PDF. Raises RuntimeError with a plain message if Qt cannot do it."""
    try:
        from PySide6.QtCore import QMarginsF
        from PySide6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument
    except Exception as exc:                                  # pragma: no cover - Qt missing
        raise RuntimeError("PDF export needs Qt: {}".format(exc))
    html_text = exporters.render_html(report, similar=similar)
    writer = QPdfWriter(path)
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setPageMargins(QMarginsF(14, 14, 14, 14), QPageLayout.Unit.Millimeter)
    doc = QTextDocument()
    doc.setHtml(html_text)
    printer = getattr(doc, "print_", None) or getattr(doc, "print")
    printer(writer)
