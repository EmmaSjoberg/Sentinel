
"""Generate PDF reports for security investigations."""

from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import (
    ParagraphStyle,
    getSampleStyleSheet,
)
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


class ReportService:

    PRIMARY = colors.HexColor("#172B4D")
    SECONDARY = colors.HexColor("#64748B")
    BACKGROUND = colors.HexColor("#F1F5F9")
    BORDER = colors.HexColor("#E2E8F0")

    SEVERITY_COLORS = {
        "CRITICAL": "#991B1B",
        "HIGH": "#B91C1C",
        "MEDIUM": "#B45309",
        "LOW": "#166534",
    }

    @staticmethod
    def safe_text(value) -> str:
        """Escape dynamic content before PDF rendering."""

        text = str(value if value is not None else "")

        text = "".join(
            character
            for character in text
            if ord(character) >= 32
            or character in "\n\t"
        )

        return escape(text).replace("\n", "<br/>")

    def create_styles(self):
        styles = getSampleStyleSheet()

        styles.add(
            ParagraphStyle(
                name="ReportTitle",
                fontName="Helvetica-Bold",
                fontSize=25,
                leading=30,
                textColor=self.PRIMARY,
                spaceAfter=8,
            )
        )

        styles.add(
            ParagraphStyle(
                name="ReportSubtitle",
                fontName="Helvetica",
                fontSize=10,
                leading=15,
                textColor=self.SECONDARY,
                spaceAfter=12,
            )
        )

        styles.add(
            ParagraphStyle(
                name="ReportHeading",
                fontName="Helvetica-Bold",
                fontSize=13,
                leading=18,
                textColor=self.PRIMARY,
                spaceBefore=16,
                spaceAfter=8,
                keepWithNext=True,
            )
        )

        styles.add(
            ParagraphStyle(
                name="ReportBody",
                fontName="Helvetica",
                fontSize=10,
                leading=15,
                alignment=TA_LEFT,
                spaceAfter=6,
                splitLongWords=True,
            )
        )

        styles.add(
            ParagraphStyle(
                name="ReportCell",
                parent=styles["ReportBody"],
                fontSize=9,
                leading=12,
                spaceAfter=0,
            )
        )

        styles.add(
            ParagraphStyle(
                name="ReportTableHeader",
                parent=styles["ReportCell"],
                fontName="Helvetica-Bold",
                textColor=colors.white,
            )
        )

        return styles

    def create_metadata_table(self, alert, styles):
        severity = str(alert.get("severity", "Unknown"))

        severity_color = self.SEVERITY_COLORS.get(
            severity,
            "#64748B",
        )

        fields = [
            ("Case ID", alert.get("id", "")),
            ("Detection rule", alert.get("rule", "")),
            ("Severity", severity),
            ("IP address", alert.get("ip_address", "")),
            ("Detected at (UTC)", alert.get("timestamp", "")),
            ("Case status", alert.get("status", "")),
        ]

        rows = []

        for label, value in fields:
            content = self.safe_text(value)

            if label == "Severity":
                content = (
                    f'<font color="{severity_color}">'
                    f"<b>{content}</b></font>"
                )

            rows.append([
                Paragraph(
                    f"<b>{label}</b>",
                    styles["ReportCell"],
                ),
                Paragraph(
                    content,
                    styles["ReportCell"],
                ),
            ])

        table = Table(
            rows,
            colWidths=[125, 385],
            hAlign="LEFT",
        )

        table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), self.BACKGROUND),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.5, self.BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ])
        )

        return table

    def create_events_table(self, events, styles):
        headers = [
            "Time (UTC)",
            "Account",
            "Result",
            "Source",
        ]

        rows = [[
            Paragraph(header, styles["ReportTableHeader"])
            for header in headers
        ]]

        for event in events:
            values = [
                event.get("timestamp", ""),
                event.get("username", ""),
                event.get("status", ""),
                event.get("source", ""),
            ]

            rows.append([
                Paragraph(
                    self.safe_text(value),
                    styles["ReportCell"],
                )
                for value in values
            ])

        table = Table(
            rows,
            colWidths=[155, 145, 80, 130],
            repeatRows=1,
            hAlign="LEFT",
        )

        table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), self.PRIMARY),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                    colors.white,
                    self.BACKGROUND,
                ]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.5, self.BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ])
        )

        return table

    def draw_footer(self, canvas, document):
        canvas.saveState()

        width, _ = A4

        canvas.setStrokeColor(self.BORDER)
        canvas.line(42, 42, width - 42, 42)

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(self.SECONDARY)

        canvas.drawString(
            42,
            28,
            "Sentinel | Local demonstration environment",
        )

        canvas.drawRightString(
            width - 42,
            28,
            f"Page {document.page}",
        )

        canvas.restoreState()

    def generate_incident_report(
        self,
        alert: dict,
        events: list[dict],
    ) -> bytes:
        """Generate an incident report entirely in memory."""

        buffer = BytesIO()

        document = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=42,
            leftMargin=42,
            topMargin=42,
            bottomMargin=60,
            title="Sentinel Incident Report",
            author="Sentinel Security Log Analyzer",
        )

        styles = self.create_styles()

        generated_at = datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")

        story = [
            Paragraph(
                "SENTINEL",
                styles["ReportSubtitle"],
            ),
            Paragraph(
                "Security Incident Report",
                styles["ReportTitle"],
            ),
            Paragraph(
                f"Generated: {generated_at}",
                styles["ReportSubtitle"],
            ),
            Spacer(1, 8),
            self.create_metadata_table(alert, styles),
        ]

        sections = [
            (
                "Detection details",
                alert.get("details")
                or "No detection details available.",
            ),
            (
                "False positive considerations",
                alert.get("false_positive_note")
                or "No additional considerations recorded.",
            ),
            (
                "Investigation notes",
                alert.get("notes")
                or "No investigation notes recorded.",
            ),
        ]

        for heading, content in sections:
            story.append(
                Paragraph(
                    heading,
                    styles["ReportHeading"],
                )
            )

            story.append(
                Paragraph(
                    self.safe_text(content),
                    styles["ReportBody"],
                )
            )

        related_events = [
            event
            for event in events
            if event.get("ip_address") == alert.get("ip_address")
        ]

        related_events.sort(
            key=lambda event: event.get("timestamp", ""),
            reverse=True,
        )

        related_events = related_events[:10]

        story.append(
            Paragraph(
                "Related authentication events",
                styles["ReportHeading"],
            )
        )

        if related_events:
            story.append(
                Paragraph(
                    "Latest authentication events from the "
                    "same IP address. These events are not "
                    "necessarily part of the detected incident.",
                    styles["ReportBody"],
                )
            )

            story.append(
                self.create_events_table(
                    related_events,
                    styles,
                )
            )

        else:
            story.append(
                Paragraph(
                    "No related authentication events found.",
                    styles["ReportBody"],
                )
            )

        story.append(
            Paragraph(
                "Report limitations",
                styles["ReportHeading"],
            )
        )

        story.append(
            Paragraph(
                "This report was generated by a local "
                "demonstration application. Rule-based "
                "detections indicate potentially suspicious "
                "activity and do not constitute proof of "
                "a security incident.",
                styles["ReportBody"],
            )
        )

        document.build(
            story,
            onFirstPage=self.draw_footer,
            onLaterPages=self.draw_footer,
        )

        result = buffer.getvalue()
        buffer.close()

        return result
