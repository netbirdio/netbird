import { useTranslation } from "react-i18next";
import { cn } from "@/lib/cn";
import { formatBytes } from "@/lib/formatters";

export const ClipboardEditor = ({
    text,
    onChange,
    masked = false,
    className,
}: {
    text: string;
    onChange: (text: string) => void;
    masked?: boolean;
    className?: string;
}) => {
    const { t } = useTranslation();
    const bytes = new TextEncoder().encode(text).length;

    return (
        <div
            role={"group"}
            aria-label={t("files.send.clipboardPreview")}
            className={cn(
                "flex flex-col gap-1 rounded-md px-2 py-1.5",
                "border border-nb-gray-850 bg-nb-gray-930",
                "focus-within:border-nb-gray-700",
                className,
            )}
        >
            {masked ? (
                <p className={"m-0 text-[0.7rem] leading-snug text-nb-gray-300 italic"}>
                    {t("files.secret.title")}
                </p>
            ) : (
                <textarea
                    value={text}
                    rows={3}
                    spellCheck={false}
                    aria-label={t("files.send.clipboardPreview")}
                    onChange={(e) => onChange(e.target.value)}
                    onKeyDown={(e) => {
                        if (e.key !== "Escape") e.stopPropagation();
                    }}
                    className={cn(
                        "m-0 w-full resize-none border-none bg-transparent p-0 outline-none",
                        "text-[0.7rem] leading-snug break-words whitespace-pre-wrap",
                        "text-nb-gray-200 select-text",
                    )}
                />
            )}
            <span className={"self-end text-[0.65rem] text-nb-gray-500 tabular-nums"}>
                {formatBytes(bytes)}
            </span>
        </div>
    );
};
