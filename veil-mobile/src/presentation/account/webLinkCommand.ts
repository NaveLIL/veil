import { Linking } from 'react-native';
import { isExplicitWebLink } from '../../interfacePreview/webLinks';

/** Handler handoff only; resolution does not mean a website was loaded. */
export async function openAccountWebLink(url: string): Promise<void> {
  if (!isExplicitWebLink(url)) throw new Error('Unsupported web link');
  await Linking.openURL(url);
}
