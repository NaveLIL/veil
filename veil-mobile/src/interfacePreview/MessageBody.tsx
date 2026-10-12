import { useLocalizedCopy } from './localization';
import { messageTranslations } from './productCopy';
import React from 'react';
import { Text, type StyleProp, type TextStyle } from 'react-native';
import type { TimelineMessage } from './conversationContract';
import type { Palette } from './appearance';
import { messageWebLinks } from './webLinks';

/** Presentation only: the host owns every explicit link command. */
export function MessageBody({ message, c, style, onOpenLink, onMessage }: {
  message: TimelineMessage; c: Palette; style: StyleProp<TextStyle>;
  onOpenLink?: (message: TimelineMessage, url: string) => void;
  onMessage?: (message: TimelineMessage) => void;
}) {
  const copy = useLocalizedCopy(messageTranslations);
  if (message.deleted || !onOpenLink) return <Text style={style}>{message.deleted ? copy.deleted : message.text}</Text>;
  const links = messageWebLinks(message.text);
  const parts: React.ReactNode[] = [];
  let offset = 0;
  links.forEach((link, index) => {
    parts.push(message.text.slice(offset, link.start));
    parts.push(<Text key={index} testID={`web-link-${message.id}-${index}`} style={{ color: c.accent }}
      onPress={event => { event.stopPropagation(); onOpenLink(message, link.url); }}
      onLongPress={onMessage ? event => { event.stopPropagation(); onMessage(message); } : undefined}>
      {message.text.slice(link.start, link.end)}
    </Text>);
    offset = link.end;
  });
  parts.push(message.text.slice(offset));
  return <Text style={style}>{parts}</Text>;
}
