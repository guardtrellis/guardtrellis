// The status bar item: whether GuardTrellis is checking, and why not. A missing or broken
// binary stays visible here (and in the Problems panel) until it is fixed, never only in a
// notification that can be dismissed.
import * as vscode from 'vscode';

export class Status implements vscode.Disposable {
  private unavailable: string | undefined;
  private problems = 0;
  private checking = true;

  constructor(private readonly item: vscode.StatusBarItem) {
    item.name = 'GuardTrellis';
    this.render();
    item.show();
  }

  /** The binary cannot be used: nothing is checked until this is cleared. */
  setUnavailable(reason: string | undefined): void {
    this.unavailable = reason;
    this.render();
  }

  /** Problems `guardtrellis doctor` reported. */
  setProblems(count: number): void {
    this.problems = count;
    this.render();
  }

  setChecking(enabled: boolean): void {
    this.checking = enabled;
    this.render();
  }

  get state(): 'not-checking' | 'problems' | 'ok' {
    return this.unavailable !== undefined ? 'not-checking' : this.problems > 0 ? 'problems' : 'ok';
  }

  private render(): void {
    const item = this.item;
    if (this.unavailable !== undefined) {
      item.text = '$(error) GuardTrellis: not checking';
      item.tooltip = `GuardTrellis is not checking files: ${this.unavailable}. Select to check the setup.`;
      item.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
      item.command = 'guardtrellis.checkSetup';
      return;
    }
    if (this.problems > 0) {
      item.text = `$(warning) GuardTrellis: ${this.problems} setup ${this.problems === 1 ? 'problem' : 'problems'}`;
      item.tooltip = 'guardtrellis doctor reported problems. Select to see them and their fixes.';
      item.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
      item.command = 'guardtrellis.showSetupReport';
      return;
    }
    item.text = '$(shield) GuardTrellis';
    item.tooltip = this.checking ? 'GuardTrellis checks open files automatically.' : 'GuardTrellis automatic checks are off.';
    item.backgroundColor = undefined;
    item.command = 'guardtrellis.showSetupReport';
  }

  dispose(): void {
    this.item.dispose();
  }
}
