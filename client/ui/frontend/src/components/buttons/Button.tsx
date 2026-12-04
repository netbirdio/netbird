import { cva, type VariantProps } from "class-variance-authority";
import { Check, Copy, Loader2 } from "lucide-react";
import { type ButtonHTMLAttributes, forwardRef, useEffect, useRef, useState } from "react";

import { cn } from "@/lib/cn";

type ButtonVariants = VariantProps<typeof buttonVariants>;

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement>, ButtonVariants {
    disabled?: boolean;
    stopPropagation?: boolean;
    copy?: string;
    loading?: boolean;
}

const buttonVariants = cva(
    [
        "relative",
        "cursor-default text-sm font-medium whitespace-nowrap shadow-xs select-none focus:z-10 focus:ring-2 focus:outline-hidden",
        "inline-flex items-center justify-center gap-2 transition-colors focus:ring-offset-1",
        "disabled:cursor-not-allowed disabled:opacity-40 dark:ring-offset-neutral-950/50 dark:disabled:text-nb-gray-300",
    ],
    {
        variants: {
            variant: {
                default: [
                    "border-neutral-200 bg-white text-neutral-900 hover:bg-neutral-100 hover:text-black focus:ring-neutral-200/50",
                    "dark:border-gray-700/30 dark:bg-nb-gray dark:text-gray-400 dark:hover:bg-zinc-800/50 dark:hover:text-nb-gray-50 dark:focus:ring-zinc-800/50",
                ],
                primary: [
                    "dark:text-gray-100 dark:ring-offset-neutral-950/50 dark:focus:ring-netbird-600/50 dark:enabled:bg-netbird dark:enabled:hover:bg-netbird-500/80 dark:enabled:hover:text-nb-gray-50 dark:disabled:bg-nb-gray-900",
                    "enabled:bg-netbird enabled:text-white enabled:hover:bg-netbird-500 enabled:focus:ring-netbird-400/50 disabled:bg-nb-gray-700",
                ],
                secondary: [
                    "border-neutral-200 bg-white text-neutral-900 hover:border-nb-gray-700 hover:bg-nb-gray-950 hover:text-black focus:ring-nb-gray-500/50 focus:ring-offset-0",
                    "dark:ring-offset-neutral-950/50 dark:focus:ring-neutral-500/20 dark:focus:ring-offset-1",
                    "dark:border-gray-700/40 dark:bg-nb-gray-920 dark:text-gray-400 dark:hover:border-gray-700/40 dark:hover:bg-nb-gray-910 dark:hover:text-nb-gray-50",
                ],
                secondaryLighter: [
                    "border-neutral-200 bg-white text-neutral-900 hover:bg-neutral-100 hover:text-black focus:ring-neutral-200/50",
                    "dark:ring-offset-neutral-950/50 dark:focus:ring-neutral-500/20",
                    "dark:border-gray-700/70 dark:bg-nb-gray-900/70 dark:text-gray-400 dark:hover:bg-nb-gray-800/60 dark:hover:text-nb-gray-50",
                ],
                subtle: [
                    "border-neutral-200 bg-neutral-50 text-neutral-900 hover:bg-neutral-100 focus:ring-neutral-200/60",
                    "dark:ring-offset-neutral-950/50 dark:focus:ring-nb-gray-200/40",
                    "dark:border-nb-gray-200 dark:bg-nb-gray-50 dark:text-nb-gray-900 dark:hover:bg-nb-gray-100 dark:hover:text-nb-gray-950",
                ],
                input: [
                    "border-neutral-200 bg-white text-neutral-900 hover:bg-neutral-100 hover:text-black focus:ring-neutral-200/50",
                    "dark:ring-offset-neutral-950/50 dark:focus:ring-neutral-500/20",
                    "dark:border-nb-gray-700 dark:bg-nb-gray-900 dark:text-gray-400 dark:hover:bg-nb-gray-900/80",
                ],
                dropdown: [
                    "border-neutral-200 bg-white text-neutral-900 hover:bg-neutral-100 hover:text-black focus:ring-neutral-200/50",
                    "dark:ring-offset-neutral-950/50 dark:focus:ring-neutral-500/20",
                    "dark:border-nb-gray-900 dark:bg-nb-gray-900/40 dark:text-gray-400 dark:hover:bg-nb-gray-900/50",
                ],
                dotted: [
                    "border-dashed border-neutral-200 bg-white text-neutral-900 hover:bg-neutral-100 hover:text-black focus:ring-neutral-200/50",
                    "dark:ring-offset-neutral-950/50 dark:focus:ring-neutral-500/20",
                    "dark:border-gray-500/40 dark:bg-nb-gray-900/30 dark:text-gray-400 dark:hover:bg-nb-gray-900/50 dark:hover:text-nb-gray-50",
                ],
                tertiary: [
                    "border-neutral-200 bg-white text-neutral-900 hover:bg-neutral-100 hover:text-black focus:ring-neutral-200/50",
                    "dark:border-gray-700/40 dark:bg-white dark:text-gray-800 dark:hover:bg-neutral-200 dark:focus:ring-zinc-800/50 dark:disabled:bg-nb-gray-920 dark:disabled:text-nb-gray-300",
                ],
                white: [
                    "border-white bg-white text-neutral-800 outline-hidden hover:bg-neutral-200 focus:ring-white/50 dark:text-gray-800 dark:disabled:bg-nb-gray-920 dark:disabled:text-nb-gray-300",
                    "dark:disabled:border-nb-gray-900 dark:disabled:bg-nb-gray-900 dark:disabled:text-nb-gray-300",
                ],
                outline: [
                    "border-neutral-200 bg-white text-neutral-900 hover:bg-neutral-100 hover:text-black focus:ring-neutral-200/50",
                    "dark:border-netbird dark:bg-transparent dark:text-netbird dark:hover:bg-nb-gray-900/30 dark:focus:ring-zinc-800/50",
                ],
                "danger-outline": [
                    "bg-transparent text-red-600 enabled:hover:bg-red-50 enabled:focus:ring-red-200/50",
                    "dark:bg-transparent dark:text-red-500 dark:enabled:hover:border-red-800/50 dark:enabled:hover:bg-red-950/50 dark:enabled:focus:bg-red-950/40 dark:enabled:focus:ring-red-800/20",
                ],
                "danger-text": [
                    "rounded-xs border-transparent bg-transparent px-0! py-0! text-red-600 shadow-none! hover:text-red-700 focus:ring-red-500/30",
                    "dark:border-transparent dark:bg-transparent dark:text-red-500 dark:ring-offset-neutral-950/50 dark:hover:text-red-600",
                ],
                "default-outline": [
                    "ring-offset-nb-gray-950/50 focus:ring-nb-gray-500/20",
                    "border-transparent bg-transparent text-nb-gray-400 hover:border-nb-gray-800/50 hover:bg-nb-gray-900/30 hover:text-nb-gray-50",
                    "data-[state=open]:border-nb-gray-800/50 data-[state=open]:bg-nb-gray-900/30 data-[state=open]:text-nb-gray-50",
                ],
                ghost: [
                    "ring-offset-nb-gray-950/50 focus:ring-nb-gray-500/20",
                    "border-transparent bg-transparent text-nb-gray-400 hover:bg-nb-gray-900/30 hover:text-nb-gray-50",
                ],
                danger: [
                    "bg-red-600 text-red-50 hover:bg-red-700 focus:bg-red-700 focus:ring-red-700/20",
                    "dark:bg-red-600 dark:text-red-100 dark:hover:border-red-800/50 dark:hover:bg-red-700 dark:focus:bg-red-700 dark:focus:ring-red-700/20",
                ],
                yellow: [
                    "enabled:bg-yellow-300 enabled:text-yellow-900 enabled:hover:bg-yellow-200 enabled:focus:ring-yellow-300/50",
                    "dark:ring-offset-neutral-950/50 dark:focus:ring-yellow-300/40",
                    "enabled:dark:bg-yellow-300 enabled:dark:text-yellow-900 enabled:dark:hover:bg-yellow-200 disabled:dark:bg-nb-gray-900",
                ],
            },
            size: {
                xs: "px-3.5 py-2.5 text-xs",
                xs2: "px-4 py-[1.1rem] text-[0.78rem] leading-0",
                sm: "px-4 py-[9px] text-sm",
                md: "px-4 py-[9px]",
                lg: "px-4 py-[9px] text-lg",
            },
            rounded: {
                true: "rounded-md",
                false: "",
            },
            border: {
                0: "border",
                1: "border border-transparent",
                2: "border border-t-0 border-b-0",
            },
        },
    },
);

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
    {
        variant = "default",
        rounded = true,
        border = 1,
        size = "md",
        stopPropagation = true,
        type = "button",
        children,
        className,
        onClick,
        disabled,
        copy,
        loading = false,
        ...props
    },
    ref,
) {
    const [copied, setCopied] = useState(false);
    const copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
    useEffect(
        () => () => {
            if (copyTimer.current) clearTimeout(copyTimer.current);
        },
        [],
    );
    const iconSize = size === "xs" ? 12 : 14;
    return (
        <button
            ref={ref}
            type={type}
            tabIndex={0}
            disabled={disabled}
            aria-disabled={loading || undefined}
            aria-busy={loading || undefined}
            className={cn(
                buttonVariants({
                    variant,
                    rounded,
                    border: border ? 1 : 0,
                    size,
                }),
                loading && "pointer-events-none",
                className,
            )}
            onClick={(e) => {
                if (stopPropagation) e.stopPropagation();
                if (loading) {
                    e.preventDefault();
                    return;
                }
                if (copy !== undefined) {
                    void navigator.clipboard
                        .writeText(copy)
                        .then(() => {
                            setCopied(true);
                            if (copyTimer.current) clearTimeout(copyTimer.current);
                            copyTimer.current = setTimeout(() => setCopied(false), 1500);
                        })
                        .catch((e: unknown) => console.warn("copy to clipboard failed", e));
                }
                onClick?.(e);
            }}
            {...props}
        >
            {loading && (
                <span
                    aria-hidden={"true"}
                    className={"absolute inset-0 flex items-center justify-center"}
                >
                    <Loader2 size={iconSize} className={"animate-spin"} />
                </span>
            )}
            <span className={cn("contents", loading && "invisible")}>
                {copy !== undefined &&
                    (copied ? (
                        <Check size={iconSize} aria-hidden={"true"} />
                    ) : (
                        <Copy size={iconSize} aria-hidden={"true"} />
                    ))}
                {children}
            </span>
        </button>
    );
});

export default Button;
