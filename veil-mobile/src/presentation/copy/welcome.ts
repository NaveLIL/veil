import { translations } from '../../interfacePreview/localization';
export const welcomeCopy = {
  eyebrow: 'МОБИЛЬНЫЙ VEIL',
  title: 'Ваше общение.\nВаша приватность.',
  description: 'Создайте новую идентичность или восстановите свою по сохранённой фразе. Номер телефона не нужен.',
  native: 'Защищённая настройка', vault: 'Зашифрованное хранилище', recovery: 'Без облачного восстановления',
  panel: 'Настройте это устройство',
  confirmation: 'Сохранение происходит после подтверждения в защищённом native-экране. Настройку можно отменить.',
  recoveryStatus: 'МАТЕРИАЛЫ ВОССТАНОВЛЕНИЯ',
  create: 'Создать идентичность', createDescription: 'Новая идентичность на этом устройстве',
  restore: 'У меня уже есть идентичность', restoreDescription: 'Вернуть идентичность, которой вы уже владеете',
  busy: 'Открыта защищённая настройка…',
  footer: 'Тестовая сборка · Veil',
  preview: 'Стартовые экраны', previewNotice: 'Макет · аккаунт не создаётся', previewBack: 'Назад к макету',
  continue: 'Продолжить',
  arrivalQuote: 'Каким бы сильным ни было шифрование,\nсамое слабое звено — человек.',
  arrivalNote: 'Будьте внимательны. Не доверяйте вслепую.',
} as const;
export const welcomeTranslations = translations(welcomeCopy, {
  eyebrow: 'VEIL MOBILE', title: 'Your conversations.\nYour privacy.',
  description: 'Create a new identity or restore yours with your recovery phrase. No phone number required.',
  native: 'Protected setup', vault: 'Encrypted vault', recovery: 'No cloud recovery', panel: 'Set up this device',
  confirmation: 'Saving requires confirmation in the protected native screen. Setup can be cancelled.',
  recoveryStatus: 'RECOVERY MATERIAL', create: 'Create identity', createDescription: 'A new identity on this device',
  restore: 'I already have an identity', restoreDescription: 'Restore an identity you already own', busy: 'Protected setup is open…',
  footer: 'Tester build · Veil',
  preview: 'Startup screens', previewNotice: 'Preview · no account is created', previewBack: 'Back to preview',
  continue: 'Continue',
  // Exact first desktop TIPS entry: veil-desktop/src/App.tsx, philosophical bridge.
  arrivalQuote: 'No matter how strong the encryption,\nthe weakest link is always human.',
  arrivalNote: 'Stay vigilant. Trust no one blindly.',
});
