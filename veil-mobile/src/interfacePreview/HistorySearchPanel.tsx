import React, { useRef } from 'react';
import {
  AccessibilityInfo,
  FlatList,
  Keyboard,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { VeilSheet, type VeilSheetControls } from './VeilSheet';
import { geometry, typography, type Palette } from './appearance';
import type { TimelineMessage } from './conversationContract';
import { historySearchTranslations } from './conversationCopy';
import { useLocalizedCopy } from './localization';

export function HistorySearchPanel({ c, reduceMotion, query, results, available, onQuery, onSelect, onClose }: {
  c: Palette; reduceMotion: boolean; query: string; results: TimelineMessage[]; available: boolean;
  onQuery: (query: string) => void; onSelect: (id: string) => void; onClose: () => void;
}) {
  const copy = useLocalizedCopy(historySearchTranslations);
  const title = useRef<Text>(null);
  const dismiss = useRef<VeilSheetControls>(null);
  const selected = useRef<string | null>(null);
  return <VeilSheet c={c} reduceMotion={reduceMotion} dismissRef={dismiss}
    onClose={() => {
      const id = selected.current;
      selected.current = null;
      if (id) onSelect(id);
      else onClose();
    }}
    closeLabel={copy.close}
    style={{height:'80%',margin:geometry.inset}}
    onShow={() => {
      if (title.current) AccessibilityInfo.sendAccessibilityEvent(title.current,'focus');
    }}>
    <SafeAreaView edges={['bottom']} style={styles.flex}>
      <View style={styles.heading}>
        <Text ref={title} accessible accessibilityRole="header" style={[typography.heading,{color:c.text}]}>{copy.title}</Text>
        <Text style={[typography.caption,{color:c.muted}]}>{copy.coverage}</Text>
        <TextInput testID="history-search-input" value={query} onChangeText={onQuery} maxLength={1024}
          accessibilityLabel={copy.input} placeholder={copy.placeholder} placeholderTextColor={c.muted}
          autoCapitalize="none" autoCorrect={false} returnKeyType="search"
          onSubmitEditing={Keyboard.dismiss} style={[styles.input,{color:c.text,backgroundColor:c.raised}]} />
        <Text accessibilityLiveRegion="polite" style={[typography.caption,{color:c.muted}]}>
          {!available ? copy.unavailable : !query.trim() ? copy.prompt : copy.count(results.length)}
        </Text>
      </View>
      <FlatList data={available ? results : []} keyExtractor={message => message.id} keyboardShouldPersistTaps="handled"
        contentContainerStyle={styles.results} initialNumToRender={12} maxToRenderPerBatch={10}
        ListEmptyComponent={available && query.trim() ? <Text style={[typography.body,{color:c.muted}]}>{copy.empty}</Text> : null}
        renderItem={({item}) => <Pressable accessibilityRole="button"
          accessibilityLabel={copy.showMessage(item.own ? copy.selfAuthor : item.author ?? copy.unknownAuthor, item.text, item.time)}
          onPress={() => {if (selected.current) return; selected.current = item.id; Keyboard.dismiss(); dismiss.current?.dismiss();}}
          style={[styles.result,{backgroundColor:c.raised}]}>
          <Text style={[typography.caption,{color:c.muted}]}>{item.own ? copy.selfAuthor : item.author ?? copy.unknownAuthor} · {item.time}</Text>
          <Text numberOfLines={3} style={[typography.body,{color:c.text}]}>{item.text}</Text>
        </Pressable>} />
    </SafeAreaView>
  </VeilSheet>;
}
const styles = StyleSheet.create({
  flex:{flex:1}, heading:{padding:16,gap:10}, input:{minHeight:geometry.touchTarget,borderRadius:geometry.radius,paddingHorizontal:12,...typography.body},
  results:{padding:16,paddingTop:0,gap:8}, result:{minHeight:geometry.touchTarget,borderRadius:geometry.radius,padding:12,gap:4},
});
