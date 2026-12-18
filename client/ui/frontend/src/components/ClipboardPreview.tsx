import { useTranslation } from "react-i18next";
import { cn } from "@/lib/cn";
import { formatBytes } from "@/lib/formatters";

// Enough to recognise which snippet is on the clipboard without turning the
// preview into a text editor; the box clamps to three lines on top of this.
const PREVIEW_CHARS = 280;

export const ClipboardPreview = ({
    text,
    masked = false,
    className,
}: {
    text: string;
    masked?: boolean;
    className?: string;
}) => {
    const { t } = useTranslation();
    const clipped = text.length > PREVIEW_CHARS;
    const bytes = new TextEncoder().encode(text).length;

    return (
        <div
            role={"group"}
            aria-label={t("files.send.clipboardPreview")}
            className={cn(
                "flex flex-col gap-1 rounded-md px-2 py-1.5",
                "border border-nb-gray-850 bg-nb-gray-930",
                className,
            )}
        >
            <p
                className={cn(
                    "m-0 text-[0.7rem] leading-snug break-words whitespace-pre-wrap",
                    "text-nb-gray-300 italic",
                    // Three lines keeps the box from crowding out whatever it
                    // is embedded in.
                    "line-clamp-3",
                )}
            >
                {masked
                    ? t("files.secret.title")
                    : clipped
                      ? `${text.slice(0, PREVIEW_CHARS)}…`
                      : text}
            </p>
            <span className={"self-end text-[0.65rem] text-nb-gray-500 tabular-nums"}>
                {formatBytes(bytes)}
            </span>
        </div>
    );
};
