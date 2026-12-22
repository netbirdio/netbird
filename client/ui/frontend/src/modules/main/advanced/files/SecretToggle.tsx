import { useId } from "react";
import { useTranslation } from "react-i18next";
import { cn } from "@/lib/cn";
import { ToggleSwitch } from "@/components/switches/ToggleSwitch";

type Props = {
    checked: boolean;
    onChange: (checked: boolean) => void;
    className?: string;
};

export const SecretToggle = ({ checked, onChange, className }: Props) => {
    const { t } = useTranslation();
    const id = useId();

    return (
        <div className={cn("flex items-center gap-2", className)}>
            <ToggleSwitch id={id} size={"small"} checked={checked} onCheckedChange={onChange} />
            <label htmlFor={id} className={"cursor-default text-xs text-nb-gray-300 select-none"}>
                {t("files.send.secret")}
            </label>
        </div>
    );
};
