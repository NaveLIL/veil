import { useLocalizedCopy } from './localization';
import { demoTranslations } from './demoCopy';
import React, { useEffect, useState } from 'react';
import { ProfilePanelFrame } from './ProfilePanelFrame';
import {
  Pressable,
  ScrollView,
  Switch,
  Text,
  TextInput,
  View,
} from 'react-native';
import {
  Bell,
  ChevronRight,
  LockKeyhole,
  MessageCircle,
  Palette as PaletteIcon,
  Settings2,
  Shield,
  Wifi,
} from 'lucide-react-native';
import { styles } from './profileStyles';
import { Palette } from './appearance';

type DemoProfile = { name: string; bio: string };
function Avatar({
  c,
  name,
  large = false,
}: {
  c: Palette;
  name: string;
  large?: boolean;
}) {
  return (
    <View
      importantForAccessibility="no-hide-descendants"
      accessibilityElementsHidden
      style={[
        styles.avatar,
        large && styles.largeAvatar,
        { backgroundColor: c.tint, borderColor: c.accent },
      ]}
    >
      <Text style={[styles.initial, { color: c.accent }]}>
        {name.slice(0, 1).toLocaleUpperCase('ru') || 'В'}
      </Text>
      <View style={[styles.statusDot, { borderColor: c.bg }]} />
    </View>
  );
}
export { FloatingProfile } from './ProfileEntry';
export function ProfilePanel({
  open,
  onClose,
  c,
  reduceMotion,
  profile,
  onProfileChange,
  appearance,
  onLock,
  onAbout,
  onScenarios,
  returnFocus,
}: {
  open: boolean;
  onClose: () => void;
  c: Palette;
  reduceMotion: boolean;
  profile: DemoProfile;
  onProfileChange: (profile: DemoProfile) => void;
  appearance: React.ReactNode;
  onLock: () => void;
  onAbout: () => void;
  onScenarios: () => void;
  returnFocus?: number;
}) {
  const copy = useLocalizedCopy(demoTranslations);
  const [tab, setTab] = useState<'profile' | 'settings'>('profile');
  const [section, setSection] = useState<
    'all' | 'appearance' | 'security' | 'notifications' | 'network'
  >('all');
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState<DemoProfile>(profile);
  const [quiet, setQuiet] = useState(false);
  useEffect(() => {
    if (!open) { setEditing(false); setDraft(profile); }
  }, [open, profile]);
  function close() {
    setEditing(false);
    setDraft(profile);
    onClose();
  }
  const labels = {
    all: copy.appSettings,
    appearance: copy.appearance,
    security: copy.security,
    notifications: copy.notifications,
    network: copy.network,
  };
  return (
    <ProfilePanelFrame open={open} onClose={close} c={c} reduceMotion={reduceMotion}
      title={tab === 'profile' ? copy.yourProfile : labels[section]} tab={tab}
      onTab={(next) => {setTab(next);setSection('all');setEditing(false);setDraft(profile);}}
      onBack={editing ? () => { setEditing(false); setDraft(profile); }
        : tab === 'settings' ? () => { if (section !== 'all') setSection('all'); else setTab('profile'); } : undefined}
      returnFocus={returnFocus}>
          {tab === 'settings' && section === 'appearance' ? (
            <View style={styles.appearance}>{appearance}</View>
          ) : (
            <ScrollView
              keyboardShouldPersistTaps="handled"
              contentContainerStyle={styles.content}
            >
              {tab === 'profile' ? (
                <>
                  <View style={[styles.banner, { backgroundColor: c.tint }]}>
                    <View
                      style={[
                        styles.bannerStripe,
                        { backgroundColor: c.accent },
                      ]}
                    />
                    <Text style={[styles.bannerBrand, { color: c.accent }]}>
                      VEIL
                    </Text>
                  </View>
                  <View style={styles.identity}>
                    <Avatar c={c} name={profile.name} large />
                    <View style={styles.flex}>
                      <Text style={[styles.profileName, { color: c.text }]}>
                        {profile.name}
                      </Text>
                      <Text style={[styles.caption, { color: c.muted }]}>
                        {copy.fictionalProfile}</Text>
                    </View>
                  </View>
                  {editing ? (
                    <>
                      <TextInput
                        accessibilityLabel={copy.profileName}
                        value={draft.name}
                        maxLength={48}
                        onChangeText={(name) =>
                          setDraft(value => ({ ...value, name }))
                        }
                        placeholder={copy.name}
                        placeholderTextColor={c.muted}
                        style={[
                          styles.input,
                          { color: c.text, backgroundColor: c.surface },
                        ]}
                      />
                      <TextInput
                        accessibilityLabel={copy.profileBio}
                        value={draft.bio}
                        maxLength={300}
                        multiline
                        onChangeText={(bio) =>
                          setDraft(value => ({ ...value, bio }))
                        }
                        placeholder={copy.bio}
                        placeholderTextColor={c.muted}
                        style={[
                          styles.input,
                          { color: c.text, backgroundColor: c.surface },
                        ]}
                      />
                    </>
                  ) : (
                    <Text style={[styles.body, { color: c.muted }]}>
                      {profile.bio}
                    </Text>
                  )}
                  <Row
                    label={editing ? copy.done : copy.editProfile}
                    icon={Settings2}
                    onPress={() => {
                      if (editing) { onProfileChange(draft); setEditing(false); }
                      else { setDraft(profile); setEditing(true); }
                    }}
                    c={c}
                  />
                  {editing && <Row label={copy.cancel} icon={Settings2} c={c}
                    onPress={() => { setEditing(false); setDraft(profile); }} />}
                  <View style={[styles.note, { backgroundColor: c.surface }]}>
                    <Shield size={20} color={c.accent} />
                    <Text
                      style={[styles.body, styles.flex, { color: c.muted }]}
                    >
                      {copy.profileNote}</Text>
                  </View>
                </>
              ) : section === 'all' ? (
                <>
                  <Row
                    label={copy.appearance}
                    icon={PaletteIcon}
                    onPress={() => setSection('appearance')}
                    c={c}
                  />
                  <Row
                    label={copy.security}
                    icon={Shield}
                    onPress={() => setSection('security')}
                    c={c}
                  />
                  <Row
                    label={copy.notifications}
                    icon={Bell}
                    onPress={() => setSection('notifications')}
                    c={c}
                  />
                  <Row
                    label={copy.network}
                    icon={Wifi}
                    onPress={() => setSection('network')}
                    c={c}
                  />
                  <Row
                    label={copy.scenarios}
                    icon={MessageCircle}
                    onPress={onScenarios}
                    c={c}
                  />
                  <Row
                    label={copy.about}
                    icon={Shield}
                    onPress={onAbout}
                    c={c}
                  />
                </>
              ) : section === 'security' ? (
                <>
                  <Text style={[styles.body, { color: c.muted }]}>
                    {copy.securityNote}</Text>
                  <Row
                    label={copy.viewLock}
                    icon={LockKeyhole}
                    onPress={onLock}
                    c={c}
                  />
                </>
              ) : section === 'notifications' ? (
                <>
                  <View style={styles.switchRow}>
                    <Text style={[styles.body, styles.flex, { color: c.text }]}>
                      {copy.silent}</Text>
                    <View style={styles.icon}>
                      <Switch
                        accessibilityLabel={copy.silent}
                        value={quiet}
                        onValueChange={setQuiet}
                        trackColor={{ false: c.line, true: c.accent }}
                      />
                    </View>
                  </View>
                  <Text style={[styles.body, { color: c.muted }]}>
                    {copy.notificationNote}</Text>
                </>
              ) : (
                <Text style={[styles.body, { color: c.muted }]}>
                  {copy.networkNote}</Text>
              )}
              <Text style={[styles.footnote, { color: c.muted }]}>
                {copy.settingsFooter}</Text>
            </ScrollView>
          )}
    </ProfilePanelFrame>
  );
}
function Row({
  label,
  icon: Icon,
  onPress,
  c,
}: {
  label: string;
  icon: typeof Shield;
  onPress: () => void;
  c: Palette;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      onPress={onPress}
      style={({ pressed }) => [
        styles.setting,
        { backgroundColor: c.surface },
        pressed && styles.pressed,
      ]}
    >
      <Icon size={21} color={c.accent} />
      <Text style={[styles.body, styles.flex, { color: c.text }]}>{label}</Text>
      <ChevronRight size={18} color={c.muted} />
    </Pressable>
  );
}
